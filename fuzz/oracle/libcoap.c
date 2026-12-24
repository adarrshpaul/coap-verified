/* Parses one datagram with libcoap and writes the result in a simple form:
 *   type, code, mid (2), token length (4), token,
 *   then for each option: 1, number (2), length (4), value,
 *   then 0, payload length (4), payload.
 * All numbers are big-endian. Returns the length, or 0 if libcoap refuses the datagram. */
#include <coap3/coap.h>
#include <string.h>

static uint8_t *put(uint8_t *p, const void *from, size_t n) {
  if (n) memcpy(p, from, n);
  return p + n;
}
static uint8_t *num(uint8_t *p, size_t v, int bytes) {
  while (bytes--) *p++ = (uint8_t)(v >> (8 * bytes));
  return p;
}

size_t oracle_parse(const uint8_t *data, size_t len, uint8_t *out) {
  static int ready;
  if (!ready) {
    coap_startup();
    coap_set_log_level(COAP_LOG_EMERG);
    ready = 1;
  }
  coap_pdu_t *pdu = coap_pdu_init(0, 0, 0, len);
  if (!pdu) return 0;
  uint8_t *p = out;
  if (coap_pdu_parse(COAP_PROTO_UDP, data, len, pdu)) {
    coap_bin_const_t token = coap_pdu_get_token(pdu);
    *p++ = (uint8_t)coap_pdu_get_type(pdu);
    *p++ = (uint8_t)coap_pdu_get_code(pdu);
    p = num(p, (size_t)coap_pdu_get_mid(pdu) & 0xffff, 2);
    p = num(p, token.length, 4);
    p = put(p, token.s, token.length);
    coap_opt_iterator_t it;
    coap_opt_t *o;
    coap_option_iterator_init(pdu, &it, COAP_OPT_ALL);
    while ((o = coap_option_next(&it))) {
      size_t n = coap_opt_length(o);
      *p++ = 1;
      p = num(p, it.number, 2);
      p = num(p, n, 4);
      p = put(p, coap_opt_value(o), n);
    }
    *p++ = 0;
    size_t n = 0;
    const uint8_t *body = NULL;
    coap_get_data(pdu, &n, &body);
    p = num(p, n, 4);
    p = put(p, body, n);
  }
  coap_delete_pdu(pdu);
  return (size_t)(p - out);
}
