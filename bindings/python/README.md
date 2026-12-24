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

Serverless platforms do not accept UDP. Put `coap-gateway` in front of them. See the
[repository README](https://github.com/adarrshpaul/coap-verified) for the full picture and the limits.
