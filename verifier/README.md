# App Attest server integration / 服务端验证

Use Node.js 24 and `npm ci --ignore-scripts` in this directory. Run `npm test` for SQLite and software P-256 tests. There is no hosted endpoint. The Flutter package does not depend on Node.js.

```js
import { DatabaseSync } from 'node:sqlite';
import { appleVerifier } from './apple.js';

const verifier = appleVerifier(new DatabaseSync('attest.sqlite'), {
  teamIdentifier: process.env.APP_ID_PREFIX,
  bundleIdentifier: process.env.BUNDLE_ID,
});
```

1. After authenticating the user, construct `ctx = { account, session, operation }` on the server. Use stable opaque strings. Bind `operation` to the action and a digest of the exact authorized parameters. Use a separate operation for enrollment. Require independent authorization and rate limits for enrollment and challenge issuance.
2. Call `verifier.issue(ctx)` for enrollment or `verifier.issue(ctx, keyId)` for a registered key. Return the bytes over TLS. With JSON transport, base64-decode the challenge before passing it to Dart `attestApple`. The challenge expires after 90 seconds.
3. Reconstruct the authenticated context on the server. Decode the returned challenge and proof to Node Buffers. On the enrollment route call `verifier.enroll(ctx, { challenge, proof, keyId })` and store the accepted ID on the device. On a sensitive operation route call `verifier.assertOperation(ctx, { challenge, proof, keyId })`. Enforce authorization again before executing the exact operation. Never accept enrollment as an operation assertion.
4. Reject exceptions, limit request sizes before decoding, and avoid logging proofs or identifiers. Retry with fresh challenges. Use a dedicated autocommit connection to one durable database shared by all workers on the same host. Protect it against rollback. Revoke compromised keys by deleting their rows. Multi-host deployments need shared atomic challenge consumption and counter updates.

Only production App Attest is accepted. Successful hardware enrollment, live Apple assertions and Android certificate validation have not been tested here. An assertion authenticates possession of an enrolled key for a challenge. It does not certify local scan results.

在独立 Node.js 24 服务中使用上述接口。服务端从登录态提取账号和会话，将具体操作及参数摘要绑定到 90 秒有效的一次性挑战。注册时调用 `issue(ctx)` 和 `enroll`，敏感操作时调用 `issue(ctx, keyId)` 和 `assertOperation`。传输使用 TLS，挑战和证明按原始字节验证。注册需要单独鉴权，执行操作前仍须检查业务权限。异常时拒绝请求，重新签发挑战。禁止将密钥标识、证明或挑战发往分析服务。

当前使用单机持久化 SQLite，需独立自动提交连接并防止数据库回滚。测试覆盖软件签名、上下文错配、重放、过期与计数器回退。仅接受生产环境 App Attest，尚无真机注册验证。本模块不验证 Android 证书链。
