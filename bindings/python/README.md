# coap-verified for Python

One CoAP app for UDP, AWS Lambda, Cloud Run and Azure Functions. The protocol rules run in Rust.

```python
from coap_verified import App

app = App()

@app.get("/sensors/{id}")
def read(req):
    return {"id": req.params["id"], "celsius": 22.3}

handler = app.lambda_handler      # AWS Lambda
# uvicorn main:app                # Cloud Run
# app.run_udp("0.0.0.0", 5683)    # a normal UDP server
```

`SecureApp` adds OSCORE: encryption from the device to your function, and a command that runs at most one time. It needs a
shared store: `DynamoStore`, `AzureTableStore` or `FirestoreStore` from `coap_verified.stores`. `Telemetry` from `coap_verified.telemetry` sends measurements in batches to Kinesis,
IoT Core, Event Hubs or Pub/Sub.

## Client

```python
from coap_verified import connect

async with await connect("coap://192.0.2.7") as lamp:
    print((await lamp.get("/light")).text())
    async for news in lamp.observe("/light"):
        print(news.response.text())
```

It repeats lost messages and joins large bodies. `keys` or `login` encrypt each request. There is no DTLS in it.

## More modules

| Import from `coap_verified` | For |
|---|---|
| `renew` | `RenewApp`: encryption without a store. Both sides make new keys after a restart |
| `ace` | `TokenApp`: access tokens with rights and an end. Also makes tokens |
| `directory` | `ResourceDirectory`: devices register, clients find them. `Registration` keeps a device in one |
| `proxy` | `serve_proxy`: a proxy with a cache |
| `dns` | DNS over CoAP |
| `senml`, `multipart`, `problem`, `cbor` | data formats |
| `stateless` | the state of a request in its token |

`RenewApp`, `TokenApp`, `ResourceDirectory` and the proxy keep their state in the memory of one process. Use them for a server,
and `SecureApp` for cloud functions.

## Cloud

Serverless platforms do not accept UDP. Put `coap-gateway` in front of them. See the
[repository README](https://github.com/adarrshpaul/coap-verified) for the full picture and the limits.
