# CORS 链式利用与上报优先级

> 落不落报告见 `vuln-report-format.md` 及当前 `ProgramProfile` / RoE。

## 链式优先原则（Chain-First）

1. **孤立低价值形态不堆砌：** 仅对公开静态接口返回 `Access-Control-Allow-Origin: *` 且无 `Access-Control-Allow-Credentials: true`、无敏感数据泄露时，价值过低，不建议孤立上报。
2. **优先构造高价值利用链：** 遇到反射任意 `Origin` / 信任 `null` / 宽松正则子域匹配且允许携带凭据（`ACAC: true`）时，优先在授权范围内串联：
   - 跨域读取高敏个人信息、Token、API Key 或内部正文；
   - 串联 XSS / 子域接管 / CSRF 完成状态修改或账户接管。
3. **最终可报性：** 以实证读到的敏感数据或链式危害为准，并遵守当前 `ProgramProfile` / RoE 规则（细节见 `../references/cors-test.md`）。
