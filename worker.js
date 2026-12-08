import { handleGate } from "./auth-gate.js";

export default {
  async fetch(request, env) {
    return handleGate(request, env, () => env.ASSETS.fetch(request));
  },
};
