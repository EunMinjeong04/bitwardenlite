# BitwardenLite

一个专为 **macOS** 打造的超轻量级 Bitwarden 伴侣应用（纯 Swift / SwiftUI + 原生 `LocalAuthentication` / Keychain，**零 Electron、零第三方依赖**），用于替代官方 Electron 客户端，提供：

1. **可配置服务器端点登录**：支持 Official US (`bitwarden.com`)、Official EU (`bitwarden.eu`)、Self-Hosted（自建 Vaultwarden / Bitwarden，单域名自动推导 `/identity` & `/api`）以及 Custom（独立 Identity / API URL），支持 2FA（TOTP / Email / YubiKey）。
2. **macOS 浏览器扩展 Touch ID 指纹解锁**：直接实现官方 `bitwarden/clients` 与 `bitwarden/sdk-internal` 的 **2026 SDK IPC 协议**（`bitwarden-ipc` Noise NN + CBOR + JSON-RPC）并兼容旧版 RSA-OAEP + AES-CBC-HMAC Native Messaging 协议。
3. **极低内存与零常驻负担**：浏览器在需要指纹解锁时按需拉起无头 Native Messaging Host（`bitwarden-lite-host`），平时**即使退出菜单栏 App 也不影响浏览器 Touch ID 解锁**。

> **关于 Safari 浏览器**：官方 Safari 扩展已在 App Bundle 内原生集成 Swift `LocalAuthentication`，不走 Native Messaging，无需通过本工具桥接即可直接使用 Touch ID。

---

## 架构概览

```text
Chromium / Firefox / Arc / Brave / Zen 浏览器扩展
  │  Native Messaging (stdin/stdout, 4B LE length + JSON)
  ▼
bitwarden-lite-host (无头 Swift CLI，按需启动)
  ├── 2026 SDK IPC: Noise_NN_P256_AESGCM_SHA256 + CBOR + JSON-RPC
  │     (DiscoverRequest / GetBiometricsStatus / UnlockBiometrics / AuthenticateBiometrics)
  ├── Legacy 兼容: setupEncryption (RSA-OAEP-SHA1) + EncString Type 2
  ├── LocalAuthentication (Touch ID 验证)
  └── macOS Security Keychain (读取由 BitwardenLite 写入的 64B User Key)

BitwardenLite.app (SwiftUI MenuBarExtra，仅配置/登录时使用)
  ├── Prelogin + PBKDF2/Argon2id + /connect/token 登录解密 User Key
  ├── 写入 macOS Keychain（SecAccess 共享信任 BitwardenLite & bitwarden-lite-host）
  └── 自动检测并生成各浏览器 NativeMessagingHosts/com.8bit.bitwarden.json
```

---

## 构建与安装（macOS）

### 前置要求
- macOS 13.0 (Ventura) 或更高版本
- Xcode 15+ 或 Swift 5.9+ Command Line Tools (`xcode-select --install`)

### 1. 运行单元测试
```bash
swift test
```

### 2. 构建 `.app` 应用包
```bash
# 仅构建当前架构（Apple Silicon 或 Intel）
./scripts/build-app.sh

# 构建通用二进制（arm64 + x86_64）
./scripts/build-app.sh --universal
```
构建产物位于 `dist/BitwardenLite.app`，将其拖入 `/Applications/` 即可。

> **GitHub Actions**：仓库内附带 `.github/workflows/build-macos.yml`，推送到 GitHub 后可直接在 `macos-15` Runner 上运行测试并下载通用二进制 zip 产物。

---

## 使用指南

1. 打开 `BitwardenLite.app`（菜单栏出现盾牌图标，不会占用 Dock）。
2. 点击 **Add Account…**：
   - 选择服务器端点（US / EU / Self-Hosted / Custom）。
   - 输入邮箱与主密码（如有 2FA 按提示完成验证）。
   - 登录成功后，主密码立即从内存擦除，仅将解密后的 **User Key** 存入 macOS 钥匙串（`WhenUnlockedThisDeviceOnly`）。
3. 点击 **Browser Integration…** → **Connect All Detected**：
   - 自动向 Chrome、Edge、Brave、Arc、Vivaldi、Opera、Firefox、Zen、LibreWolf 等浏览器的 `NativeMessagingHosts/com.8bit.bitwarden.json` 写入 `bitwarden-lite-host` 路径（并自动递归创建缺失目录，修复官方客户端在 Firefox 下的常见问题）。
4. 回到浏览器 Bitwarden 插件：**设置 → 账户安全 → 启用“使用生物识别解锁”**。

---

## 协议与密码学细节

- **KDF**：支持 PBKDF2-HMAC-SHA256（≥5000 次）及纯 Swift 实现的 RFC 9106 Argon2id v13（按官方 `kdf.rs` 规范对邮箱先做 `SHA-256` 再作为盐）。
- **密钥拉伸与解密**：HKDF-Expand (`"enc"` / `"mac"`) + EncString Type 0/2 解密，已对齐 `bitwarden-crypto` 官方单元测试向量。
- **IPC 加密信道**：完整实现 `bitwarden-ipc` 的 CBOR 帧格式（`HandshakeStart` / `HandshakeFinish` / `TransportFrame` / `CryptoInvalidated`）与 Noise NN 握手（`Noise_NN_P256_AESGCM_SHA256`、`Noise_NN_25519_AESGCM_SHA256`、`Noise_NN_25519_ChaChaPoly_BLAKE2s`）及 `IpcFragment` 分片重组。
- **日志排查**：`bitwarden-lite-host` 绝不向 `stdout` 打印日志；运行日志位于 `~/Library/Logs/BitwardenLite/host.log`。
