// Encryption from the device to this function (RFC 8613). See the variable `oscore` of each cloud module.
import { SecureApp } from 'coap-verified';

/** `find` gets the ID of a device and returns `{ name, secret }`, or `undefined` for an unknown one. */
export function secure(app, token, store, find) {
  return new SecureApp(app, {
    token,
    store,
    async keys(kid) {
      const device = await find(`key-${Buffer.from(kid).toString('hex')}`);
      return device && { name: device.name, masterSecret: Buffer.from(device.secret, 'hex') };
    },
  });
}
