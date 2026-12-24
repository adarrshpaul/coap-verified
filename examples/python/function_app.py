"""Azure Functions, Python v2 model."""

import azure.functions as func

from main import app as coap

app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)  # COAP_TOKEN protects it.


@app.route(route="coap", methods=["POST"])
async def coap_http(req: func.HttpRequest) -> func.HttpResponse:
    return await coap.azure_function(req)
