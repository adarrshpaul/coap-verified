import { type CoapRequest, CoapResponse } from './app.js';

/** One measurement, as it goes to the cloud service. The same in the Python package. */
export interface TelemetryRecord {
  /**
   * With `SecureApp`, the same for each copy of a request. Use it to remove duplicates: a message can
   * arrive two times if the reply of the service is lost.
   */
  id: string;
  device: string;
  path: string;
  /** Milliseconds since 1970, when the server got it. */
  time: number;
  /** The CoAP Content-Format number, or null. */
  format: number | null;
  /** The payload in base64. */
  data: string;
}

/** Where measurements go. */
export interface TelemetrySink {
  maxRecords: number;
  /** For the JSON text of all records in one call. */
  maxBytes: number;
  /** Throws if nothing was stored. Returns one `false` for each record that was not stored. */
  send(records: TelemetryRecord[]): Promise<boolean[] | void>;
}

export interface TelemetryOptions {
  /** How long the first measurement waits for others. Default 50 ms. The device waits too. */
  waitMs?: number;
  /** Bytes in memory that are not stored yet. More are refused with 5.03. Default 16 MiB. */
  maxPending?: number;
  /** Accept measurements without a verified device name. The `device` is then empty. */
  anonymous?: boolean;
}

interface Waiting {
  record: TelemetryRecord;
  size: number;
  done: (stored: boolean) => void;
}

/**
 * Joins the measurements of many devices into large calls. That is cheaper than one call for each.
 *
 * A device gets 2.04 only after the service stored its measurement, and 5.03 if that failed. So
 * nothing that a device believes to be stored is lost if this server stops.
 *
 * It joins requests that run in one process at the same time: `serveUdp`, Cloud Run or Azure
 * Functions. A Lambda instance runs one request at a time, so there each call has one record.
 */
export class Telemetry {
  readonly #sink: TelemetrySink;
  readonly #options: Required<TelemetryOptions>;
  #waiting: Waiting[] = [];
  #size = 0;
  #pending = 0;
  #timer: ReturnType<typeof setTimeout> | undefined;

  constructor(sink: TelemetrySink, options: TelemetryOptions = {}) {
    this.#sink = sink;
    this.#options = { waitMs: 50, maxPending: 16 * 1024 * 1024, anonymous: false, ...options };
  }

  /** A handler for `app.post`. */
  readonly handler = async (request: CoapRequest): Promise<CoapResponse> => {
    if (!request.identity && !this.#options.anonymous) return new CoapResponse(null, { code: '4.01' });
    const format = request.option(12);
    const record: TelemetryRecord = {
      id: request.id ?? crypto.randomUUID(),
      device: request.identity ?? '',
      path: request.path,
      time: Date.now(),
      format: format ? format.reduce((n, b) => n * 256 + b, 0) : null,
      data: base64(request.payload),
    };
    if (await this.add(record)) return new CoapResponse(null, { code: '2.04' });
    // It never has a place, so the device must not send it again.
    if (encode(record).length > this.#sink.maxBytes) return new CoapResponse(null, { code: '4.13' });
    // Different times, so that the devices do not all come back together.
    const maxAge = 5 + Math.floor(Math.random() * 26);
    return new CoapResponse('not stored', { code: '5.03', options: [[14, Uint8Array.of(maxAge)]] });
  };

  /** `true` if the service stored the record. Never throws. */
  add(record: TelemetryRecord): Promise<boolean> {
    const size = encode(record).length;
    const { maxRecords, maxBytes } = this.#sink;
    if (size > maxBytes || this.#pending + size > this.#options.maxPending) return Promise.resolve(false);
    return new Promise((done) => {
      if (this.#size + size > maxBytes) this.#send();
      this.#waiting.push({ record, size, done });
      this.#size += size;
      this.#pending += size;
      if (this.#waiting.length >= maxRecords) this.#send();
      else this.#timer ??= setTimeout(() => this.#send(), this.#options.waitMs);
    });
  }

  #send(): void {
    clearTimeout(this.#timer);
    this.#timer = undefined;
    const batch = this.#waiting;
    this.#waiting = [];
    this.#size = 0;
    if (batch.length > 0) void this.#deliver(batch);
  }

  async #deliver(batch: Waiting[]): Promise<void> {
    let stored: boolean[] | void;
    try {
      stored = await this.#sink.send(batch.map((w) => w.record));
    } catch (error) {
      console.error('telemetry not stored', error);
      stored = batch.map(() => false);
    }
    batch.forEach(({ size, done }, i) => {
      this.#pending -= size;
      done(stored ? stored[i] === true : true);
    });
  }
}

function base64(b: Uint8Array): string {
  let s = '';
  for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode(...b.subarray(i, i + 8192));
  return btoa(s);
}

const encode = (r: TelemetryRecord) => new TextEncoder().encode(JSON.stringify(r));

/** AWS Kinesis Data Streams. Pass `new Kinesis({})` of `@aws-sdk/client-kinesis`. */
export function kinesisSink(client: { putRecords(input: any): Promise<any> }, streamName: string): TelemetrySink {
  return {
    maxRecords: 500,
    // The default limit of a stream for one record is 1 MiB. AWS describes no error of one record for that,
    // only one of the whole call. For a stream with a higher limit, you can set more.
    maxBytes: 1_000_000,
    async send(records) {
      // Kinesis can store a part of a call and still answer 200.
      const r = await client.putRecords({
        StreamName: streamName,
        Records: records.map((t) => ({ Data: encode(t), PartitionKey: partition(t.device) })),
      });
      return records.map((_, i) => r.Records?.[i]?.SequenceNumber !== undefined);
    },
  };
}

/**
 * AWS IoT Core: one MQTT message for each measurement, on `<prefix>/<device>/<path>`. Pass
 * `new IoTDataPlane({ endpoint })` of `@aws-sdk/client-iot-data-plane`. IoT Core has no batches.
 */
export function iotCoreSink(client: { publish(input: any): Promise<unknown> }, prefix: string): TelemetrySink {
  return {
    maxRecords: 1,
    maxBytes: 128 * 1024,
    async send([t]) {
      // A device must not write to the topics of others: "/", "+" and "#" are not in a name.
      const parts = [t!.device, ...t!.path.split('/').filter(Boolean)].map(encodeURIComponent);
      await client.publish({ topic: [prefix, ...parts].join('/'), qos: 1, payload: encode(t!) });
    },
  };
}

/**
 * Azure Event Hubs. Pass an `EventHubProducerClient`. A call is stored as a whole or not at all.
 * The records of one device can go to different partitions, so sort by `time` when you read.
 */
export function eventHubsSink(producer: { sendBatch(events: any[]): Promise<void> }): TelemetrySink {
  return {
    maxRecords: 1000,
    // The limit is 1 MB with the headers of each event.
    maxBytes: 500_000,
    send: (records) => producer.sendBatch(records.map((t) => ({ body: t, messageId: t.id }))),
  };
}

/**
 * Google Cloud Pub/Sub. Pass `new PubSub().topic(name)`. The library of Google makes the batches. A
 * BigQuery subscription with "use table schema" writes the records into a table without code.
 */
export function pubSubSink(topic: { publishMessage(message: any): Promise<string> }): TelemetrySink {
  return {
    maxRecords: 1000,
    maxBytes: 5_000_000,
    async send(records) {
      const sent = await Promise.allSettled(
        records.map((t) => topic.publishMessage({ data: encode(t), attributes: { device: t.device, id: t.id } })),
      );
      const failed = sent.find((r) => r.status === 'rejected');
      if (failed) console.error('Pub/Sub refused a message', (failed as PromiseRejectedResult).reason);
      return sent.map((r) => r.status === 'fulfilled');
    },
  };
}

/**
 * Cloudflare Queues, or the stream of a Pipeline. Two requests on Workers cannot share a batch in
 * memory, so each one sends its own message and the queue makes the batches: `max_batch_size`.
 */
export function queueSink(queue: () => { send(message: any): Promise<unknown> }, pipeline = false): TelemetrySink {
  return {
    maxRecords: 1,
    maxBytes: 128 * 1024,
    async send([t]) {
      await queue().send(pipeline ? [t] : t);
    },
  };
}

/** Kinesis permits 256 characters, and at least one. */
const partition = (device: string) => encodeURIComponent(device).slice(0, 256) || 'unknown';
