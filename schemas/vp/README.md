# OAN VP v1 schemas

本目录冻结 OAN VP Profile v1 的 Presentation Request、Verifiable Presentation、委托凭证主体、验证结果和本地 JSON-LD context。生产实现只能加载已固定并校验内容哈希的 context，不得把远程下载作为默认行为。

本版本只支持完整 VC 构成 VP，不包含选择性披露、SD-JWT、BBS 或零知识证明。

`oan-vp-context-v1.sha256` 保存对 context JSON 进行规范化键排序后计算的 SHA-256，用于离线固定和发布校验。
