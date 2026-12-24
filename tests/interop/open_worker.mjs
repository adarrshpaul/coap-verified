// For local tests only: a Worker with no token.
import { createApp } from '../../examples/typescript/app.mjs';

export default { fetch: createApp().fetch };
