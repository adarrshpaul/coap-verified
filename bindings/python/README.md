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

Serverless platforms do not accept UDP. Put `coap-gateway` in front of them. See the
[repository README](https://github.com/adarrshpaul/coap-verified) for the full picture and the limits.
