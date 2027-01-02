# coap-verified for Python

One CoAP app for UDP, AWS Lambda, Cloud Run and Azure Functions. The protocol rules run in Rust.

```python
import os
from coap_verified import App

app = App(token=os.environ["COAP_TOKEN"])  # HTTP callers must send it. UDP does not use it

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

It repeats lost messages and joins large bodies. `keys` or `login` encrypt each request with OSCORE. For WebSockets
(`coap+ws://` and `coaps+ws://`, with optional `tls=Certificates(ca, server=...)`), install the optional extra with
`pip install 'coap-verified[ws]'`. Over WebSockets, a request fails
with `RequestError('timeout')` after 60 s without an answer (`timeout=`, in seconds). While a request waits or an
observation runs, the client sends a CoAP Ping after a quarter of that time in silence, and gives up the connection if
nothing arrives in another quarter. A server that does not answer the upgrade fails with `RequestError('handshake')`
after 10 s.

## DTLS

```python
from coap_verified import SharedKey

# 16 random bytes for each device. `request.identity` is then "lamp-7".
server = await app.serve_dtls("0.0.0.0", devices={"lamp-7": key})

lamp = await connect("coaps://192.0.2.7", dtls=SharedKey("lamp-7", key))
```

With certificates (PEM, ECDSA only), the server has `certificate=Certificate(chain, key)`, and `client_ca` if devices must
have one too. The client has `dtls=Certificates(ca, certificate)`. It uses DTLS 1.3, or 1.2 if the server has nothing newer.
A device with a Connection ID keeps its session after a new address. Lists of withdrawn certificates are not read, and nobody
outside the project has reviewed this code.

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

[A function for each cloud, step by step](https://github.com/adarrshpaul/coap-verified#use-it-in-the-cloud). The framework of Google
Cloud accepts only a plain function, so write one that returns `app.cloud_function(request)`.

Serverless platforms do not accept UDP. Put `coap-gateway` in front of them. See the
[repository README](https://github.com/adarrshpaul/coap-verified) for the full picture and the limits.
