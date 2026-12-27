/* The libcoap server for run.py and scale.py: libcoap PORT [IDLE_SESSIONS] */
#include <coap3/coap.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void answer(coap_pdu_t *response, const char *text) {
  uint8_t format[4];
  coap_pdu_set_code(response, COAP_RESPONSE_CODE_CONTENT);
  coap_add_option(response, COAP_OPTION_CONTENT_FORMAT,
                  coap_encode_var_safe(format, sizeof format, COAP_MEDIATYPE_TEXT_PLAIN), format);
  coap_add_data(response, strlen(text), (const uint8_t *)text);
}

static void temperature(coap_resource_t *r, coap_session_t *s, const coap_pdu_t *request,
                        const coap_string_t *query, coap_pdu_t *response) {
  (void)r, (void)s, (void)request, (void)query;
  answer(response, "22.3 C");
}

static void count(coap_resource_t *r, coap_session_t *s, const coap_pdu_t *request,
                  const coap_string_t *query, coap_pdu_t *response) {
  static int runs;
  char text[16];
  (void)r, (void)s, (void)request, (void)query;
  snprintf(text, sizeof text, "%d", ++runs);
  answer(response, text);
}

int main(int argc, char **argv) {
  if (argc != 2 && argc != 3) return 2;
  coap_startup();
  coap_address_t address;
  coap_address_init(&address);
  address.addr.sin.sin_family = AF_INET;
  address.addr.sin.sin_port = htons((uint16_t)atoi(argv[1]));
  address.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  coap_context_t *context = coap_new_context(NULL);
  if (!context || !coap_new_endpoint(context, &address, COAP_PROTO_UDP)) return 1;
  if (argc == 3) coap_context_set_max_idle_sessions(context, (unsigned)atoi(argv[2]));
  coap_resource_t *r = coap_resource_init(coap_make_str_const("temperature"), 0);
  coap_register_request_handler(r, COAP_REQUEST_GET, temperature);
  coap_add_resource(context, r);
  r = coap_resource_init(coap_make_str_const("count"), 0);
  coap_register_request_handler(r, COAP_REQUEST_POST, count);
  coap_add_resource(context, r);
  while (coap_io_process(context, COAP_IO_WAIT) >= 0) {}
  return 1;
}
