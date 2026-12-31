// @vercel/oidc stub —— ai SDK 的 provider-auth 传递依赖（CJS 动态 require 在
// workerd ESM 下不可用）；靶场仅用 API-key 调用路径，此模块功能不会被触达。
const noop = async () => ({ ok: true, stub: true });
export const getToken = noop;
export const getContext = noop;
export const getVercelOidcToken = noop;
export const getTokenForString = noop;
export const authorize = noop;
export const handleAuthRequest = noop;
export const authConfigSchema = {};
export const tokenConfigSchema = {};
export const prepareTokenConfig = async () => ({});
export const prepareAuthConfig = async () => ({});
const proxied: Record<string, unknown> = {};
for (const k of Object.keys({ getToken, authorize })) proxied[k] = noop;
export default proxied;
