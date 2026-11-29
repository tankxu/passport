# 旧版 connect 客户端

客户端来自环境变量 `PASSPORT_CLIENTS`（JSON 数组）。不设置就没有任何客户端。每一项是 `{ id, redirects, requires?, provision? }`。密钥只放在 Worker secret `CLIENT_SECRETS` 里，值是一个 JSON 对象，键是客户 id，值是该客户的 `client_secret`。多出来的键会被忽略。整段缺失、不是对象或不是合法 JSON 时，所有客户的换票都返回 401。某个 id 没有字符串密钥时，只拒绝那一个客户。不要把 `CLIENT_SECRETS` 写进 wrangler 的 `vars`。

`requires` 表示这个客户端只有在同一个 `sub` 已经关联了另一个客户端时才能授权或建关联。令牌响应里会带 `<id>_allowed`。`provision` 是授权时若缺少该关联，就用 `LINK_SERVICE_KEY` 去叫的 URL。

`sub` 使用 Better Auth 的用户 ID。`snapshot` 读取邮箱、验证状态和显示名称。`ensureLink` 使用 `schema.sql` 里的 D1 表。Worker 需启用 `nodejs_compat`，以使用 `node:crypto` 比较密钥。
