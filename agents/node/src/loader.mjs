// ESM customization loader registered via `node:module`'s `register()`.
// Fail-open passthrough hook; framework & sink ESM wrappers attach here as needed.

export async function initialize() {
  // Reserved for passing hooked module list from main thread to loader thread.
}

export async function load(url, context, nextLoad) {
  return nextLoad(url, context);
}
