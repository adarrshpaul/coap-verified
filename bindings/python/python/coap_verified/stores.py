"""Stores for :class:`coap_verified.SecureApp`. Each one replaces a record only if nobody changed
it since the read. The records and tables are the same as in the TypeScript package."""

from __future__ import annotations

import threading
from typing import Any, Dict, Optional, Tuple

Stored = Optional[Tuple[str, Any]]


class MemoryStore:
    """For tests and for one process. All data is gone when the process stops."""

    def __init__(self) -> None:
        self._rows: Dict[str, Tuple[str, int]] = {}
        self._lock = threading.Lock()

    def load(self, key: str) -> Stored:
        return self._rows.get(key)

    def save(self, key: str, data: str, version: Any) -> bool:
        with self._lock:
            old = self._rows.get(key)
            if (old[1] if old else None) != version:
                return False
            self._rows[key] = (data, (version or 0) + 1)
            return True


class DynamoStore:
    """AWS DynamoDB: pass ``boto3.client("dynamodb")`` and a table with the string partition key
    ``id``. Do not use a global table in more than one region: it merges writes later."""

    def __init__(self, client: Any, table: str) -> None:
        self._client = client
        self._table = table

    def load(self, key: str) -> Stored:
        # The default read can be old.
        item = self._client.get_item(TableName=self._table, Key={"id": {"S": key}}, ConsistentRead=True).get("Item")
        return (item["data"]["S"], item["version"]["N"]) if item else None

    def save(self, key: str, data: str, version: Any) -> bool:
        condition: Dict[str, Any] = {"ConditionExpression": "attribute_not_exists(id)"}
        if version is not None:
            condition = {
                "ConditionExpression": "#v = :old",
                "ExpressionAttributeNames": {"#v": "version"},
                "ExpressionAttributeValues": {":old": {"N": version}},
            }
        item = {"id": {"S": key}, "data": {"S": data}, "version": {"N": str(int(version or 0) + 1)}}
        try:
            self._client.put_item(TableName=self._table, Item=item, **condition)
            return True
        except Exception as e:
            code = getattr(e, "response", {}).get("Error", {}).get("Code")
            if code == "ConditionalCheckFailedException":
                return False
            raise


class AzureTableStore:
    """Azure Table Storage or Cosmos DB for Table: pass an ``azure.data.tables.TableClient``."""

    def __init__(self, table: Any) -> None:
        self._table = table

    def load(self, key: str) -> Stored:
        try:
            e = self._table.get_entity(key, "coap")
        except Exception as error:
            if getattr(error, "status_code", None) == 404:
                return None
            raise
        return e["data"], e.metadata["etag"]

    def save(self, key: str, data: str, version: Any) -> bool:
        from azure.core import MatchConditions

        entity = {"PartitionKey": key, "RowKey": "coap", "data": data}
        # Azure replaces the record without a check if the ETag is missing, or if it is "*".
        if version is not None and (not isinstance(version, str) or version in ("", "*")):
            raise ValueError("the record has no ETag")
        try:
            if version is None:
                self._table.create_entity(entity)
            else:
                self._table.update_entity(
                    entity, mode="replace", etag=version, match_condition=MatchConditions.IfNotModified
                )
            return True
        except Exception as error:
            # 404: deleted since the load.
            if getattr(error, "status_code", None) in (404, 409, 412):
                return False
            raise


class FirestoreStore:
    """Google Cloud Firestore: pass a collection of ``google.cloud.firestore.Client``."""

    def __init__(self, client: Any, collection: str) -> None:
        self._client = client
        self._collection = client.collection(collection)

    def load(self, key: str) -> Stored:
        doc = self._collection.document(key).get()
        return (doc.to_dict()["data"], doc.update_time) if doc.exists else None

    def save(self, key: str, data: str, version: Any) -> bool:
        from google.api_core.exceptions import Aborted, AlreadyExists, FailedPrecondition, NotFound

        doc = self._collection.document(key)
        try:
            if version is None:
                doc.create({"data": data})
            else:
                doc.update({"data": data}, option=self._client.write_option(last_update_time=version))
            return True
        except (Aborted, AlreadyExists, FailedPrecondition, NotFound):
            # Aborted: several clients wrote this document at the same time, and this write is not in it.
            return False
