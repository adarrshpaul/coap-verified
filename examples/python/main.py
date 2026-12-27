"""One app for every platform.

UDP:              python main.py 5683
AWS Lambda:       handler = main.handler
Google Cloud Run: uvicorn main:app --host 0.0.0.0 --port 8080
Azure Functions:  see function_app.py

Set COAP_TOKEN for the HTTP platforms, and give the same value to coap-gateway.
"""

import os
import sys
import time

from coap_verified import App

# As a UDP server, it has no HTTP callers.
app = App() if __name__ == "__main__" else App(token=os.environ["COAP_TOKEN"])


@app.get("/temperature", rt="temperature")
def temperature(request):
    return "22.3 C"


@app.get("/large")
def large(request):
    return b"\xff" * 5000


@app.get("/slow")
def slow(request):
    time.sleep(3)
    return "done"


@app.get("/me")
def me(request):
    """The device name that the gateway verified with DTLS."""
    return request.identity or "unknown"


@app.post("/echo")
async def echo(request):
    return request.payload


handler = app.lambda_handler

if __name__ == "__main__":
    app.run_udp("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 5683)
