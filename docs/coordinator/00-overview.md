# certmesh 协调者总览
阶段0：W-01 设计（CA 结构/证书与 nexus 身份映射/信任模型）→W-02 骨架。
阶段1：W-10 私有 CA（签发/吊销 CRL/OCSP 简化版）；W-11 设备注册协议（nexus 身份→设备证书）；W-12 轮换与吊销自动化；W-13 服务 mTLS 接入（agent-runtime/api 等对接示例）；W-14 certwarden 联动（公网+内部证书统一视图）；W-15 e2e。
D1：CA 根私钥离线保管（HSM 思路，文件加密起步）；D2：与 nexus vault 集成存私钥。
