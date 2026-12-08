import { handleGate } from "../auth-gate.js";

export async function onRequest(context) {
  return handleGate(context.request, context.env, () => context.next());
}
