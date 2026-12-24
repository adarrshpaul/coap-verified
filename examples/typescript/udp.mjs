// A normal UDP server: node udp.mjs [port]
import { serveUdp } from 'coap-verified/udp';
import { createApp } from './app.mjs';

const server = await serveUdp(createApp(), { port: Number(process.argv[2] ?? 5683) });
console.log(`listening on UDP port ${server.port}`);
