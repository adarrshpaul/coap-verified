import type { SharedStore } from './secure.js';

/** For tests and for one process. All data is gone when the process stops. */
export function memoryStore(): SharedStore {
  const records = new Map<string, { data: string; version: number }>();
  return {
    load: async (key) => records.get(key),
    async save(key, data, version) {
      if (records.get(key)?.version !== version) return false;
      records.set(key, { data, version: ((version as number | undefined) ?? 0) + 1 });
      return true;
    },
  };
}

interface DurableStorage {
  get(key: string): Promise<unknown>;
  transaction<T>(run: (txn: { get(key: string): Promise<unknown>; put(key: string, value: unknown): Promise<void> }) => Promise<T>): Promise<T>;
}

/**
 * Cloudflare Durable Objects: pass `ctx.storage`. Use one object for each device. The platform
 * holds back each answer until the write before it is on disk.
 */
export function durableStore(storage: DurableStorage): SharedStore {
  type Row = { data: string; version: number } | undefined;
  return {
    load: async (key) => (await storage.get(key)) as Row,
    save: (key, data, version) =>
      storage.transaction(async (txn) => {
        const row = (await txn.get(key)) as Row;
        if (row?.version !== version) return false;
        await txn.put(key, { data, version: (row?.version ?? 0) + 1 });
        return true;
      }),
  };
}

const isNamed = (error: unknown, name: string) => (error as { name?: string } | undefined)?.name === name;
const statusOf = (error: unknown) => (error as { statusCode?: number } | undefined)?.statusCode;

interface DynamoClient {
  getItem(input: any): Promise<{ Item?: Record<string, any> | undefined }>;
  putItem(input: any): Promise<unknown>;
}

/**
 * AWS DynamoDB: pass `new DynamoDB({})` from `@aws-sdk/client-dynamodb`, and a table with the string
 * partition key `id`. Do not use a global table in more than one region: it merges writes later.
 */
export function dynamoStore(client: DynamoClient, table: string): SharedStore {
  return {
    async load(id) {
      // The default read can be old.
      const { Item } = await client.getItem({ TableName: table, Key: { id: { S: id } }, ConsistentRead: true });
      return Item && { data: Item.data.S, version: Item.version.N };
    },
    async save(id, data, version) {
      const next = String(Number(version ?? 0) + 1);
      const condition =
        version === undefined
          ? { ConditionExpression: 'attribute_not_exists(id)' }
          : {
              ConditionExpression: '#v = :old',
              ExpressionAttributeNames: { '#v': 'version' },
              ExpressionAttributeValues: { ':old': { N: version } },
            };
      try {
        await client.putItem({
          TableName: table,
          Item: { id: { S: id }, data: { S: data }, version: { N: next } },
          ...condition,
        });
        return true;
      } catch (error) {
        if (isNamed(error, 'ConditionalCheckFailedException')) return false;
        throw error;
      }
    },
  };
}

interface AzureTable {
  getEntity(partition: string, row: string): Promise<Record<string, any>>;
  createEntity(entity: any): Promise<unknown>;
  updateEntity(entity: any, mode: 'Replace', options: { etag: string }): Promise<unknown>;
}

/** Azure Table Storage or Cosmos DB for Table: pass a `TableClient` from `@azure/data-tables`. */
export function azureTableStore(table: AzureTable): SharedStore {
  return {
    async load(key) {
      try {
        const e = await table.getEntity(key, 'coap');
        return { data: e.data as string, version: e.etag };
      } catch (error) {
        if (statusOf(error) === 404) return undefined;
        throw error;
      }
    },
    async save(key, data, version) {
      const entity = { partitionKey: key, rowKey: 'coap', data };
      // Azure replaces the record without a check if the ETag is missing, or if it is "*".
      if (version !== undefined && (typeof version !== 'string' || version === '' || version === '*')) {
        throw new Error('the record has no ETag');
      }
      try {
        if (version === undefined) await table.createEntity(entity);
        else await table.updateEntity(entity, 'Replace', { etag: version as string });
        return true;
      } catch (error) {
        // 404: deleted since the load.
        if ([404, 409, 412].includes(statusOf(error) ?? 0)) return false;
        throw error;
      }
    },
  };
}

interface FirestoreCollection {
  doc(id: string): {
    get(): Promise<{ exists: boolean; updateTime?: any; data(): any }>;
    create(data: any): Promise<unknown>;
    update(data: any, precondition: { lastUpdateTime: any }): Promise<unknown>;
  };
}

/** Google Cloud Firestore: pass a collection from `@google-cloud/firestore`. */
export function firestoreStore(collection: FirestoreCollection): SharedStore {
  const NOT_FOUND = 5;
  const ALREADY_EXISTS = 6;
  const FAILED_PRECONDITION = 9;
  // Several clients wrote this document at the same time, and this write is not in it.
  const ABORTED = 10;
  return {
    async load(key) {
      const doc = await collection.doc(key).get();
      return doc.exists ? { data: doc.data().data, version: doc.updateTime } : undefined;
    },
    async save(key, data, version) {
      const doc = collection.doc(key);
      try {
        if (version === undefined) await doc.create({ data });
        else await doc.update({ data }, { lastUpdateTime: version });
        return true;
      } catch (error) {
        const code = (error as { code?: number }).code;
        if ([NOT_FOUND, ALREADY_EXISTS, FAILED_PRECONDITION, ABORTED].includes(code ?? 0)) return false;
        throw error;
      }
    },
  };
}
