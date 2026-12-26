# LightBWS

[![Docker Build and Push](https://github.com/ca-x/lightbws/actions/workflows/docker.yml/badge.svg)](https://github.com/ca-x/lightbws/actions/workflows/docker.yml)  [![Release](https://github.com/ca-x/lightbws/actions/workflows/release.yml/badge.svg)](https://github.com/ca-x/lightbws/actions/workflows/release.yml)

LightBWS 是一个可持久化、自托管的 Bitwarden Secrets Manager server。单个发布二进制同时包含 Axum 和 SeaORM 后端、内嵌的 React/Astryx 管理界面、SDK 兼容接口、加密导入导出，以及定时远程备份。

[English](README.md)

## 本分支与上游的区别

本仓库是 [ca-x/lightbws](https://github.com/ca-x/lightbws) 的分支，包含上游 0.2.7 的全部内容以及以下改动。本分支没有自己的发布版本或版本标签，**上游的镜像和发布二进制不包含这里的任何改动**。要运行本分支，请使用镜像 `ghcr.io/ben-kenney/lightbws:main`，或从源码构建。

### 一览

| 方面 | 上游 0.2.7 | 本分支 |
| --- | --- | --- |
| 已存储的密钥和项目名称的加密 | 使用由仓库中公开常量派生的同一个密钥，所有安装都相同，因此任何人拿到数据库副本都能解密 | 每个安装使用自己的随机密钥，保存在数据目录之外的密钥文件中。见[组织密钥](#组织密钥)。 |
| Web 登录 | 仅密码 | 密码，外加可选的身份验证器应用验证码（含恢复码）或通行密钥。见[两步验证登录](#两步验证登录)和[通行密钥](#通行密钥)。 |
| 密码最小长度 | 无 | 新建和修改的密码至少 12 个字符 |
| 登录失败 | 不记录客户端地址 | 以 fail2ban 可读取的格式记录客户端地址，按地址限速，且未知用户与真实用户耗时相同。见 [fail2ban](docs/fail2ban.md)。 |
| 密钥历史 | 只保留当前值 | 保留旧版本（默认 20 个），可以恢复。见[密钥版本历史](#密钥版本历史)。 |
| 机器账户访问 | 可以授予用户和用户组访问权限，但这些授权从未生效 | 只能授予项目，用户和用户组授权会被拒绝 |
| Web 界面的密钥列表 | 随列表加载所有值 | 只加载键名。显示、复制或编辑值时只读取该密钥，并写入审计 |
| SDK 客户端 | 可以修改访问策略、编辑回收站中的密钥 | 两者都不能。`bws secret list` 等批量读取会写入审计 |
| 备份目标 | 只允许公网地址，但 IPv6 检查有漏洞 | 补上 IPv6 漏洞。设置 `LIGHTBWS_ALLOW_PRIVATE_BACKUP_TARGETS=true` 可允许私有网络 |
| 固定凭据测试账户（`LIGHTBWS_ENABLE_UPSTREAM_COMPATIBILITY_ACCOUNT`） | 可用，默认关闭 | 已移除。设为 `true` 时 LightBWS 拒绝启动 |
| 手机 | 表格和对话框在小屏幕上难以使用 | 表格、对话框和搜索适配小屏幕。见[移动端](#移动端)。 |
| 机器访问令牌 | 不显示创建时间 | 增加 **创建日期** 列 |
| 密钥最后访问时间 | 不记录 | 密钥列表增加 **最后访问** 列；机器账户读取值时更新，包括 `bws secret list` 和同步等批量读取；在 Web 界面中查看不计入 |
| 容器镜像 | `ghcr.io/ca-x/lightbws`、`docker.io/czyt/lightbws` | `ghcr.io/ben-kenney/lightbws`（`:main` 和 `:sha-<提交>`），只有 CI 通过后才发布 |
| Docker 卷 | `/data` | `/data` 和 `/keys`（密钥文件）。两者都要备份。 |

较小的修复：过期会话每小时删除一次；退出登录的 Cookie 属性与登录时一致；S3 上传按实际发送的路径签名；审计写入失败不再让已完成的修改返回错误；密钥材料不再需要时会从内存中清除。

### 新增设置

| 变量 | 用途 |
| --- | --- |
| `LIGHTBWS_ORGANIZATION_KEY_FILE` | 组织密钥文件的位置。在 Docker 之外必须设置；镜像使用 `/keys/organization.key`。 |
| `LIGHTBWS_PUBLIC_URL` | 用户在浏览器中打开的地址。设置后启用通行密钥。 |
| `LIGHTBWS_RESET_2FA_FOR` | 启动时移除某个用户的第二步验证，用于被锁在外面的管理员。 |
| `LIGHTBWS_SECRET_HISTORY_LIMIT` | 每个密钥保留的旧版本数量（默认 `20`）。 |
| `LIGHTBWS_IP_HEADER` | 反向代理后携带客户端地址的请求头，例如 `X-Real-IP`。 |
| `LIGHTBWS_LOG_FILE` | 日志的纯文本副本，例如供 fail2ban 使用。 |
| `LIGHTBWS_ALLOW_PRIVATE_BACKUP_TARGETS` | 允许私有网络中的备份端点。 |

除 Docker 之外的密钥文件路径外，其余都是可选的。完整说明见[配置](#配置)。

### 从上游升级

把上游安装迁移到本分支是单向的。切换前请先阅读：

- **先备份数据卷。** 首次启动时，本分支会把所有已存储的密钥改用新的实例密钥加密，并新增数据库表。之后上游无法读取该数据库，回退只能恢复这份备份。两种升级方式见[从 0.2.7 及更早版本升级](#从-027-及更早版本升级)。
- **备份新的密钥文件。** 丢失它就会丢失所有已存储的密钥。
- **重新创建机器访问令牌。** 迁移时上游安装的所有令牌都会被吊销。
- **如果设置了 `LIGHTBWS_ENABLE_UPSTREAM_COMPATIBILITY_ACCOUNT=true`，请删除它。** 否则 LightBWS 不会启动。
- **机器账户不再接受用户或用户组授权。** 上游会保存这些授权，但从未使用：机器账户始终只能由管理员管理。机器账户的 **管理访问权限** 对话框现在只提供项目，`PUT /api/v1/machines/{id}/access` 会拒绝授予用户或用户组的请求，SDK 路由 `PUT /api/service-accounts/{id}/access-policies/people` 会拒绝任何授权。旧版本保存的授权仍保留在数据库和归档中，因此旧归档仍可导入，但不会产生任何效果。发送这类授权的脚本需要停止发送。
- **创建或修改密码时，密码至少需要 12 个字符。** 已有密码仍可继续使用。

### 拉取请求

每项改动都以单独的拉取请求合并到本分支：

| 拉取请求 | 改动 |
| --- | --- |
| [#3](https://github.com/ben-kenney/lightbws/pull/3) | 每个实例使用自己的组织密钥，并为已有数据提供升级路径 |
| [#5](https://github.com/ben-kenney/lightbws/pull/5) | 被拒绝的登录写入日志，供 fail2ban 使用 |
| [#6](https://github.com/ben-kenney/lightbws/pull/6) | 密钥版本历史 |
| [#7](https://github.com/ben-kenney/lightbws/pull/7) | 使用身份验证器应用和恢复码的两步验证登录 |
| [#8](https://github.com/ben-kenney/lightbws/pull/8) | 通行密钥 |
| [#9](https://github.com/ben-kenney/lightbws/pull/9) | 发布容器镜像到 GHCR |
| [#13](https://github.com/ben-kenney/lightbws/pull/13) | 合并上游 0.2.7 |
| [#14](https://github.com/ben-kenney/lightbws/pull/14) | 手机布局 |
| [#15](https://github.com/ben-kenney/lightbws/pull/15) | 机器访问令牌的 **创建日期** 列 |
| [#16](https://github.com/ben-kenney/lightbws/pull/16) | 安全修复：SDK 访问策略和回收站编辑、登录耗时与限速、备份地址过滤、密钥列表的值与批量读取审计、旧版本可见性、清除密钥材料、12 字符密码 |
| [#17](https://github.com/ben-kenney/lightbws/pull/17) | **不兼容变更：** 移除机器账户的用户和用户组授权；会话清理、退出登录 Cookie、S3 签名、审计写入失败、只有 CI 通过后才发布镜像 |
| [#20](https://github.com/ben-kenney/lightbws/pull/20) | 密钥列表的 **最后访问** 列 |

## Secrets Manager 不是密码管理器

LightBWS 实现的是 Bitwarden Secrets Manager 工作流。Secrets Manager 和密码管理器都会保护敏感数据，但它们面向的用户、接入方式和使用场景完全不同。

| 维度 | 密码管理器 | Secrets Manager / LightBWS |
| --- | --- | --- |
| 主要用户 | 个人、家庭和办公团队 | 应用程序、机器账户、开发者、DevOps 和 CI/CD 流水线 |
| 常见数据 | 网站账号密码、个人密码、Passkey 和支付信息 | API Key、数据库凭据、服务令牌、部署密钥和基础设施配置 |
| 访问方式 | 人在解锁保险库后手动复制，或使用浏览器、移动端自动填充 | 程序通过 SDK、CLI、API 或环境变量注入读取指定密钥 |
| 集成对象 | 浏览器、桌面客户端和移动 App | 构建流水线、部署系统、容器、服务器和自动化工具 |
| 权限与审计 | 以个人保险库或共享保险库为中心 | 以项目、机器账户、团队授权、轮换流程和审计记录为中心 |

密码管理器的典型流程是：浏览器 → 打开网站 → 自动填充某个人的登录信息。Secrets Manager 的典型流程是：应用或 CI 流水线 → 使用机器账户认证 → 只读取本次任务需要的密钥 → 部署应用或连接基础设施。

LightBWS 适合为服务注入数据库连接地址、向 GitHub Actions 提供 API 令牌，或者管理 Homelab 中的部署凭据。它不能替代 Bitwarden Password Manager：LightBWS 不提供个人密码保险库、浏览器自动填充、Passkey 管理、家庭密码共享或数据泄露监控。两类产品可以配合使用。密码管理器保护“人使用的凭据”，Secrets Manager 负责把“软件需要的凭据”安全地交给程序和自动化流程。

## 创建流程

导航中的「新建」集中提供密钥、项目、机器账户、用户和用户组的创建入口，各资源页的新建按钮也使用同一流程。项目创建后可直接添加密钥或配置权限；填写密钥时也能就地创建并选中项目，不丢失草稿。打开项目即可筛选其中的密钥，并分享当前项目地址。管理员仍可创建不属于项目的密钥。

## 界面截图

![LightBWS 登录界面](screenshoot/login-zh.png)

![LightBWS 控制台](screenshoot/dashboard-zh.png)

![LightBWS 审计日志保留策略](screenshoot/audit-zh.png)

### 移动端

<p align="center">
  <img src="screenshoot/login-mobile-zh.png" width="360" alt="LightBWS 移动端登录界面">
  <img src="screenshoot/dashboard-mobile-zh.png" width="360" alt="LightBWS 移动端控制台">
</p>

## 功能

- 使用 SQLite 持久化数据，启用 WAL、外键和并发访问保护。
- 支持通过环境变量初始化管理员，并在 Web 界面管理用户和用户组。
- 支持为用户、用户组和机器账户配置项目权限与密钥直接权限，权限分为只读和读写。
- 支持项目、密钥、机器账户、软删除回收站和一次性访问令牌展示。
- 为每个密钥保留有限数量的历史版本，网页或 SDK 客户端的误修改可以查看并撤销。
- Web 界面支持可选的两步验证登录，兼容任意身份验证器应用（TOTP）和通行密钥，提供一次性恢复码，并可设置为强制启用。通行密钥也可以免密码直接登录。
- 审计日志支持关闭记录、按保留天数自动清理和手动清空。
- 使用 Cookie 会话、CSRF 防护、Argon2id 密码、加密备份凭据和安全响应头。
- Web 界面支持中文和英文，提供 7 个 Astryx 内置主题，以及跟随系统、浅色和深色模式。
- 支持默认使用口令加密的可移植范围导入导出。
- 支持将可选范围备份写入兼容 S3 的存储和 WebDAV，默认加密，明文能力需显式开放。
- 前端已嵌入每个发布二进制，不需要单独的 Web 服务器。
- 提供 Linux GNU/musl、macOS、Windows 发布压缩包，以及多架构 GHCR 和 Docker Hub 镜像。

## 快速开始

### Docker

```bash
docker run --name lightbws --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -v lightbws-data:/data \
  -v lightbws-keys:/keys \
  -e LIGHTBWS_ADMIN_USERNAME=admin \
  -e LIGHTBWS_ADMIN_PASSWORD='replace-with-a-long-password' \
  ghcr.io/ben-kenney/lightbws:main
```

打开 `http://127.0.0.1:8080`。文档中的 Docker 默认配置只监听本机回环地址。远程访问时，请通过 HTTPS 反向代理访问 LightBWS，并设置 `LIGHTBWS_COOKIE_SECURE=true`。不要把 HTTP 端口直接暴露到不可信网络。

仓库内提供了可直接使用的 `docker-compose.yml`：

```bash
cp .env.example .env
# 编辑 .env，设置唯一且足够长的 LIGHTBWS_ADMIN_PASSWORD。
docker compose up -d
docker compose logs -f lightbws
```

如果 `LIGHTBWS_ADMIN_PASSWORD` 为空，Compose 会拒绝启动，因此公开模板不会被用作已安装实例的管理员密码。命名卷 `lightbws-data` 会在容器升级后继续保留 SQLite 数据库和生成的 `master.key`。独立的命名卷 `lightbws-keys` 保存组织密钥文件，详见[组织密钥](#组织密钥)。

Compose 文件默认使用上游镜像 `ghcr.io/ca-x/lightbws:latest`，其中不包含本分支的改动。要用 Compose 运行本分支，请在 `.env` 中设置 `LIGHTBWS_IMAGE=ghcr.io/ben-kenney/lightbws:main`。上游镜像会同时发布到 `ghcr.io/ca-x/lightbws` 和 `docker.io/czyt/lightbws`。

更新到最新发布镜像：

```bash
docker compose pull
docker compose up -d
```

如需固定到本分支的某次构建，可在 `.env` 中设置 `LIGHTBWS_IMAGE=ghcr.io/ben-kenney/lightbws:sha-<短提交号>`（上游发布版本使用 `ghcr.io/ca-x/lightbws:0.2.7` 这类标签固定）。执行 `docker compose down` 会保留数据卷，执行 `docker compose down -v` 会永久删除数据卷。

### 发布二进制

从 GitHub Releases 下载当前平台的压缩包，然后运行：

```bash
export LIGHTBWS_DATA_DIR=./data
export LIGHTBWS_ORGANIZATION_KEY_FILE=/etc/lightbws/organization.key
export LIGHTBWS_ADMIN_USERNAME=admin
export LIGHTBWS_ADMIN_PASSWORD='replace-with-a-long-password'
./lightbws
```

管理员环境变量仅在数据库为空时使用。已有数据库不会再次从环境变量初始化。

## 配置

`.env.example` 的前三项只用于配置 Docker Compose，LightBWS 进程不会直接读取它们：

| Compose 变量 | 默认值 | 用途 |
| --- | --- | --- |
| `LIGHTBWS_IMAGE` | `ghcr.io/ca-x/lightbws:latest` | Compose 拉取的容器镜像。Docker Hub 对应地址为 `docker.io/czyt/lightbws:latest`。 |
| `LIGHTBWS_LISTEN_ADDRESS` | `127.0.0.1` | 发布端口绑定的宿主机地址。除非通过 HTTPS 反向代理或可信网络访问，否则应保留回环地址。 |
| `LIGHTBWS_PORT` | `8080` | 映射到容器内 `8080` 端口的宿主机端口。 |

其余变量会传入 LightBWS 容器：

| 变量 | 默认值 | 用途 |
| --- | --- | --- |
| `LIGHTBWS_BIND` | `0.0.0.0:8080` | HTTP 监听地址。 |
| `LIGHTBWS_DATA_DIR` | `data` | SQLite 数据库和生成的主密钥目录。 |
| `LIGHTBWS_ORGANIZATION_KEY_FILE` | 必填（镜像中为 `/keys/organization.key`） | 加密所有已存储项目名称和密钥的组织密钥文件。必须位于 `LIGHTBWS_DATA_DIR` 之外，首次启动时自动生成。 |
| `LIGHTBWS_ADMIN_USERNAME` | 无 | 初始管理员用户名。 |
| `LIGHTBWS_ADMIN_PASSWORD` | 无 | 初始管理员密码，至少 12 个字符。仅在创建首个管理员时检查。 |
| `LIGHTBWS_COOKIE_SECURE` | `false` | 要求 Web 会话 Cookie 只通过 HTTPS 传输。使用 HTTPS 反向代理时启用。 |
| `LIGHTBWS_MASTER_KEY` | 自动生成 | 用于加密存储备份凭据和自动备份归档的 Base64url 或十六进制 32 字节密钥。 |
| `LIGHTBWS_ALLOW_PLAINTEXT_BACKUPS` | `false` | 允许在单次导出或备份目标中显式选择明文模式，加密模式仍为默认值。 |
| `LIGHTBWS_ALLOW_PRIVATE_BACKUP_TARGETS` | `false` | 允许备份端点位于私有网络（例如 `10.0.0.0/8`、`192.168.0.0/16` 或 `fd00::/8`），如本地 S3 兼容服务或 WebDAV 共享。仍然要求 HTTPS，并始终拒绝回环、链路本地和未指定地址。 |
| `LIGHTBWS_IP_HEADER` | 无 | 反向代理传递客户端地址的请求头，例如 `X-Real-IP`。用于登录失败日志和登录限流。仅在所有请求都经过该代理时设置。参见 [fail2ban](docs/fail2ban.md)。 |
| `LIGHTBWS_LOG_FILE` | 无 | 额外将纯文本日志追加写入此文件，例如供 fail2ban 读取。 |
| `LIGHTBWS_SECRET_HISTORY_LIMIT` | `20` | 每个密钥保留的历史版本数量，取值 `0` 至 `1000`。设为 `0` 时停止记录新版本，但不会删除已有历史。详见[密钥版本历史](#密钥版本历史)。 |
| `LIGHTBWS_REQUIRE_2FA` | `off` | 哪些用户登录 Web 界面时必须使用两步验证：`off`（由用户自行决定）、`admins` 或 `all`。详见[两步验证登录](#两步验证登录)。 |
| `LIGHTBWS_RESET_2FA_FOR` | 无 | 启动时移除该用户名的两步验证，用于管理员被锁在外面的情况。启动一次后请移除此变量。 |
| `LIGHTBWS_PUBLIC_URL` | 无 | 用户在浏览器中打开的地址，例如 `https://secrets.example.com`。设置后启用[通行密钥](#通行密钥)，通行密钥与该主机名绑定。必须为 HTTPS，开发环境可使用 `http://localhost`。 |
| `RUST_LOG` | `lightbws=info,tower_http=info` | 结构化日志过滤器。 |

镜像已经设置 `LIGHTBWS_BIND=0.0.0.0:8080` 和 `LIGHTBWS_DATA_DIR=/data`。原生二进制部署可以覆盖这两个运行时变量；Compose 部署通常应通过 `LIGHTBWS_LISTEN_ADDRESS` 和 `LIGHTBWS_PORT` 调整宿主机映射。

如果未设置 `LIGHTBWS_MASTER_KEY`，LightBWS 会使用安全随机源生成密钥，并写入数据目录下的 `master.key`。在 Unix 系统上，该文件权限为仅所有者可读写（`0600`）。建议使用这种默认方式，并将该文件与 SQLite 数据库一起持久化。

如果需要手动设置 `LIGHTBWS_MASTER_KEY`，密钥必须是随机生成的 32 字节（256 bit）数据，不能使用任意 32 字符字符串。LightBWS 支持 64 个十六进制字符，或者不带填充的 Base64url 编码。32 字节密钥编码为 Base64url 后通常是 43 个字符。推荐使用更简单的十六进制格式：

```bash
openssl rand -hex 32
```

如需生成不带填充的 Base64url 格式：

```bash
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n'
```

请妥善保管并单独备份主密钥。不要在未重新加密受保护数据的情况下轮换或替换它。密钥一旦丢失或改变，已有的备份凭据和加密备份文件将无法恢复。

### 组织密钥

项目名称和密钥以 Bitwarden 密文形式存储，使用每个实例独有的随机 512 位组织密钥（AES-256-CBC 加 HMAC-SHA256）。LightBWS 在首次启动时生成该密钥，并以仅所有者可读的权限（Unix 上为 `0600`）写入 `LIGHTBWS_ORGANIZATION_KEY_FILE`。密钥文件必须位于 `LIGHTBWS_DATA_DIR` 之外，因此单独拿到数据目录副本、卷快照或其备份都无法解密。

- 请把密钥文件当作凭据对待。它不会写入日志或 `.lightbws` 归档，也不要与数据库放在同一份未加密备份中。
- 请单独备份。**密钥文件丢失即意味着所有已存储的密钥丢失**，无法恢复。
- 数据库会记录该密钥的校验值。使用不同的密钥文件时 LightBWS 拒绝启动；对已绑定密钥的数据库，也不会自动生成新密钥。
- SDK 客户端不会收到明文密钥。每个访问令牌的第二部分是创建令牌时生成的 16 个随机字节；服务器只保存用它包装后的组织密钥，并丢弃令牌的这一部分。仅凭数据库或代码仓库都无法解开。

从 Docker 卷中备份密钥文件（Compose 会在卷名前加上项目名，例如 `lightbws_lightbws-keys`，可用 `docker volume ls` 查看）：

```bash
docker run --rm -v lightbws-keys:/keys:ro -v "$PWD":/out busybox \
  cp /keys/organization.key /out/organization.key.backup
chmod 600 organization.key.backup
```

请把副本存放在数据库备份之外的地方，例如密码管理器；密钥只有一行文本。恢复到空卷时，将其复制回 `/keys/organization.key`，属主为 uid `65532`，权限为 `0600`。

保护范围：泄露的数据库文件、卷快照、数据目录备份和容器导出。不保护：已被攻破的运行中主机。服务器需要在内存中持有密钥来向 Web 界面提供明文，因此能控制运行进程或读取密钥文件的人可以读取所有密钥。仍建议同时使用卷或磁盘加密（LUKS、ZFS 原生加密）。

### 从 0.2.7 及更早版本升级

0.2.7 及更早版本让所有实例共用一个由本仓库中公开常量派生的密钥，因此任何拿到数据库副本的人都能解密加密列。有两种方式可以把这些数据迁移到实例独有的密钥下。无论哪种方式：

- 旧实例的所有机器访问令牌都会被吊销。请在 Web 界面中重新创建，并更新使用它们的客户端。
- `LIGHTBWS_ENABLE_UPSTREAM_COMPATIBILITY_ACCOUNT` 已移除，因为其公开固定凭据只能通过暴露组织密钥才能工作；该变量设为 `true` 时 LightBWS 拒绝启动。
- 迁移前的数据库副本、快照、备份和归档仍可用公开密钥读取。确认新实例正常后，请删除或重新保护它们。

#### 方式一：原地升级

1. 停止 LightBWS，并复制数据目录或数据卷，以便回滚。
2. 在同一份数据上启动新版本，并让 `LIGHTBWS_ORGANIZATION_KEY_FILE` 指向数据目录之外（Docker 镜像和 Compose 文件已使用 `lightbws-keys` 卷）。
3. 首次启动时，LightBWS 会生成密钥文件，并在单个事务中重新加密所有仍可用公开密钥解密的值；只有确认没有任何值仍可用公开密钥解密时才提交。请检查日志行 `bound database to its organization key`：`legacy_before` 是重新加密的数量，`legacy_after` 必须为 `0`，`revoked_access_tokens` 是被吊销的旧令牌数。
4. 备份新的密钥文件（见[组织密钥](#组织密钥)）。

此后旧版本无法再读取该数据库；回滚需要恢复第 1 步的副本。

#### 方式二：导出后导入到新实例

这种方式在旧实例退役前不会改动它。

1. 在 0.2.7 实例中打开 **导入与导出**，范围选择 **完整实例**，设置口令并下载加密导出。默认范围只包含项目和密钥；完整实例还包括用户、用户组、机器账户、授权策略、审计数据和备份目标。
2. 按[快速开始](#快速开始)安装新版本，使用独立的数据目录和密钥卷，并备份其密钥文件。
3. 在新实例中打开 **导入与导出**，选择归档并输入口令。若要让新实例与旧实例完全一致，请勾选“替换当前持久化数据”；这会替换安装时创建的用户并使所有会话失效，之后请用旧实例中的账户登录。
4. LightBWS 会把导入的项目名称和密钥从公开密钥重新加密到新的组织密钥下。请在 Web 界面中打开几个密钥，确认内容正确。
5. 导入的备份目标处于停用状态，请检查后重新启用。
6. 停止旧实例，然后删除或重新保护其数据和导出的归档。

## 权限模型

LightBWS 按照 Bitwarden Secrets Manager 的模型实现权限系统。系统只有一个组织边界，不存在个人密钥空间。网页创建的密钥可以不属于项目；永久删除项目后，其中的加密密钥也会变为无项目状态。

| 实体 | 用途 | 权限方式 |
| --- | --- | --- |
| 项目 | 对相关密钥进行分组，也是主要权限边界。 | 用户、用户组和机器账户可以获得只读或读写权限。 |
| 机器账户 | 代表 CI/CD、应用和其他非人工客户端。 | 使用一次性访问令牌认证，每个项目可以配置不同权限。 |
| 密钥 | 保存一组敏感名称和值；通过网页管理时可以不属于项目。 | 可以直接为用户、用户组或机器账户增加只读或读写权限，并与项目权限叠加。 |

管理员负责管理用户、用户组、机器账户、项目和授权。机器账户及其令牌只能由管理员管理；机器账户可以获得项目和密钥授权，但不接受用户或用户组授权。普通成员只能看到自己可读取的项目与密钥。读写权限决定用户能否创建、编辑、移动或删除密钥。系统会在每次请求时计算用户组继承关系，因此修改权限后无需重启服务或客户端。

## 密钥版本历史

修改密钥的名称、值或备注时，系统会保留被替换的内容。这包括在网页中的修改、SDK 客户端（例如 `bws secret edit`）的修改，以及导入时覆盖已有密钥的情况。仅移动密钥所属项目，或保存时没有任何变化，不会产生新版本。

- 在密钥上打开“版本历史”，可以看到每个版本被替换的时间、操作者以及变更的字段。列表不包含任何值；查看某个版本时才会单独读取，并写入一条 `secret.version.read` 审计事件。
- “恢复此版本”需要对该密钥有写权限。它只恢复名称、值和备注，不改变所属项目和访问策略，并把被替换的当前内容保存为新版本，因此恢复操作本身也可以撤销。SDK 客户端会在下次同步时看到恢复后的值。
- 查看历史需要对该密钥有读权限。每个版本还会记录被替换时密钥所在的项目，只有能在该项目中读取此密钥（或对密钥有直接授权）的人才能看到该版本，因此把密钥移到范围更大的项目不会泄露它在原项目中的旧值。恢复版本也需要同样的权限。管理员可以在不删除密钥的情况下清空其历史。
- 每个密钥保留最新的 `LIGHTBWS_SECRET_HISTORY_LIMIT` 个版本（默认 20 个），记录新版本时会丢弃更早的版本。移入回收站不会影响历史；永久删除密钥时历史也会一并删除。
- 历史与当前密钥的存储方式完全相同，使用组织密钥加密，并随密钥一起包含在备份和导出中。

历史中包含旧的密钥值。轮换已泄露的密钥后，泄露的值仍会保留在历史中，直到超出保留数量或由管理员清空该密钥的历史。

## 两步验证登录

Web 界面用户可以为登录增加第二步验证，支持任意基于时间的验证码（TOTP）身份验证器应用，例如 Aegis、2FAS、Google Authenticator 或密码管理器。机器账户和 SDK 访问令牌不受影响。

- 每个用户在“设置 → 安全”中开启：确认密码，扫描二维码（或手动输入设置密钥），再输入一次验证码。二维码在浏览器中绘制，不会向任何外部服务发送数据。
- 设置完成时会一次性显示十个恢复码。每个恢复码可代替验证码登录一次。生成新恢复码会使旧恢复码失效。
- 关闭两步验证、生成新恢复码和修改自己的密码都需要输入密码和当前验证码（仅以通行密钥作为第二步验证的账户只需密码）。开启两步验证或修改密码会退出该用户的其他会话。
- `LIGHTBWS_REQUIRE_2FA=admins` 或 `all` 会强制启用。受此约束但尚未设置的用户可以登录，但会停留在设置页面，完成设置后才能继续，之后也无法关闭。
- 管理员可以在“用户”页面重置其他用户的两步验证。该用户会被退出登录，之后仅用密码即可登录。如果唯一的管理员被锁在外面，请使用 `LIGHTBWS_RESET_2FA_FOR=<用户名>` 启动一次 LightBWS，然后移除该变量。
- 每个验证码只能使用一次；一次登录尝试最多允许输错五次，并在五分钟后失效；错误的验证码按来源地址限流。失败记录会以 `reason=invalid_second_factor` 写入日志，格式与 [fail2ban](docs/fail2ban.md) 读取的一致。
- 验证器密钥使用实例主密钥加密存储，恢复码仅保存哈希。两者随导出或备份的用户范围一起迁移，因此恢复后的实例会保留所有人的两步验证。请妥善保护此类归档。

### 通行密钥

通行密钥（WebAuthn）使用指纹、面容、设备 PIN 或安全密钥登录。浏览器只会把它交给创建时所在的站点，因此仿冒的登录页面无法获得任何可重复使用的信息。

- **前提条件。** 将 `LIGHTBWS_PUBLIC_URL` 设置为用户实际输入的地址，并通过 HTTPS 提供该地址（除 `localhost` 外，浏览器不会在普通 HTTP 上提供通行密钥）。使用反向代理时，应填写代理的公开地址，而不是 LightBWS 监听的地址。未设置时通行密钥相关选项会被隐藏，其他功能不受影响。
- **添加。** 在“设置 → 安全”中选择“添加通行密钥”，确认密码并为其命名。通行密钥算作第二步验证：添加第一个时会发放恢复码并退出该用户的其他会话，与设置身份验证器应用完全相同。用户可以只使用通行密钥、只使用身份验证器应用，或两者并用，任意一种都满足 `LIGHTBWS_REQUIRE_2FA`。
- **登录。** 输入密码后使用通行密钥代替验证码；或选择“使用通行密钥登录”跳过密码：LightBWS 始终要求验证器验证用户身份（PIN 或生物识别），因此通行密钥本身已经是两个因素。
- **同步或仅限设备。** 列表会显示通行密钥是由其提供方同步（例如手机或密码管理器的云端），还是仅存在于一台设备上。请至少注册两个，或保管好恢复码，以免丢失设备后无法登录。
- **移除。** 移除通行密钥需要输入密码。当策略要求两步验证时，无法移除最后一个第二步验证方式。管理员重置和 `LIGHTBWS_RESET_2FA_FOR` 也会移除通行密钥。
- **更换主机名**会使所有已注册的通行密钥失效，因为通行密钥与主机名绑定。此时用户需使用密码加验证码或恢复码登录，然后重新注册。恢复到不同主机名实例上的备份同理；通行密钥随用户范围一起备份，只包含公钥。
- 如果之后移除了 `LIGHTBWS_PUBLIC_URL`，仅有通行密钥作为第二步验证的用户仍需完成第二步，只能使用恢复码，或请管理员重置。
- LightBWS 不请求证明（attestation），因此不会获知验证器的品牌或型号。支持 ES256、EdDSA 和 RS256 密钥。如果签名计数器没有递增（可能意味着验证器被复制），登录会被拒绝并写入 `user.passkey.counter_regression` 审计事件。失败记录会以 `reason=invalid_passkey` 写入日志，供 [fail2ban](docs/fail2ban.md) 使用。

每次变更都会写入审计日志（`user.passkey.add`、`user.passkey.rename`、`user.passkey.remove`、`user.2fa.enable`、`user.2fa.disable`、`user.2fa.reset`、`user.2fa.recovery_code.used`、`user.2fa.recovery_codes.regenerate`、`user.password.change`）。

## 审计日志

管理员可以在 Web 界面配置审计日志的生命周期：

- 关闭记录时停止写入新事件，已有历史不会被删除。
- 开启自动清理后，每小时检查一次，可设置 1 至 3650 天的保留期。
- 确认后可手动清空全部审计事件。

审计事件只保存操作者、操作、资源标识、结果和时间，不会记录密钥值。

记录的事件包括：单个密钥读取（`secret.read`）、SDK 批量读取如 `bws secret list` 和同步（`secret.read.bulk`，每个请求一条）、Web 登录和退出（`user.login`、`user.logout`）、导出和导入（`transfer.export`、`transfer.export.plaintext`、`transfer.import`、`transfer.import.replace`）、备份目标的变更、测试和运行（`backup.target.*`、`backup.run`，定时运行的操作者为系统）、访问策略变更（`policy.replace`）以及审计设置变更（`audit.settings.update`；清空日志后会保留一条记录清空者的 `audit.clear` 事件）。密钥页面只列出键名而不含值；显示、复制或编辑值时才单独读取该密钥并记录 `secret.read`。会交出数据的事件（读取和导出）在数据返回之前写入，无法写入时请求失败。其他事件在修改保存之后写入；如果写入失败，错误会记录到日志，请求仍然成功，因此已完成的修改不会被报告为失败。数据库禁止普通代码修改或删除审计事件，清理操作只能在受控事务中临时打开删除闸门。

## SDK 和 BWS

LightBWS 实现官方 SDK 使用的 Secrets Manager 路由。网页新建项目和 Secret 默认都兼容 BWS，不需要选择网页或 SDK 类型。无项目 Secret 也按 Bitwarden 密文保存，通过直接授权机器账户即可在 BWS 使用；项目用于继承权限，并提供 fnox 所需的项目 ID。请在网页创建机器账户、复制一次性凭据、授予一个或多个项目或单个 Secret，再将客户端指向 LightBWS 基础地址。凭据交换会签发随机的一小时 Bearer 令牌，并将摘要写入 SQLite。过期的 Web 会话和机器会话每小时删除一次。每次 SDK 请求都会检查令牌是否过期，以及机器账户是否仍处于有效状态。

请使用 Web 界面创建的机器账号。访问令牌显示时请完整复制：冒号后的部分是 LightBWS 不会保存的每令牌密钥，令牌丢失后无法再次显示，只能重新创建。

```bash
export BWS_ACCESS_TOKEN='0.<token-id>.<client-secret>:<per-token-key>'
bws --server-url https://lightbws.example.com project list
```

官方 SDK 和 `bws` 的发布构建强制使用 HTTPS。部署时请通过 HTTPS 反向代理访问 LightBWS。仓库中的调试版 SDK 演示可在本地开发时使用 HTTP。

仓库在 `demo/sdk-demo` 提供官方 Rust SDK 往返演示：

```bash
LIGHTBWS_URL=http://127.0.0.1:8080 \
BWS_ACCESS_TOKEN="$BWS_ACCESS_TOKEN" \
cargo run --manifest-path demo/sdk-demo/Cargo.toml
```

演示会完成认证，创建项目和密钥，读取并列出它们，然后删除测试数据。运行前需要先为机器账户授予至少一个项目的读写权限。

无论通过网页还是 SDK 客户端创建，项目名称和项目内 Secret 都会以 Bitwarden 密文保存在 SQLite 中。网页会为已授权登录用户解密；BWS 与 SDK 客户端则在本地解密兼容接口的响应。已有的旧版网页专用项目仍可在网页编辑，但不会出现在 SDK 响应中。永久清除任何项目都只解除关联，不删除其中的 Secret，也不改变其存储格式。无项目的加密 Secret 可通过机器账户直接授权继续在 BWS 中使用；项目删除后，按项目 ID 配置的 fnox 不再适用。

### Fnox

Fnox 的 Bitwarden Secrets Manager provider 会调用本机安装的 `bws` CLI。请先在网页或 BWS 中创建项目和 Secret，为机器账户授权，再配置项目 ID 与 Secret 名称：

```toml
[providers]
bws = { type = "bitwarden-sm", project_id = "your-project-id" }

[secrets]
DATABASE_URL = { provider = "bws", value = "database-url" }
```

```bash
export BWS_ACCESS_TOKEN='<机器账号访问令牌>'
export BWS_SERVER_URL='https://lightbws.example.com'
fnox get DATABASE_URL
fnox exec -- npm start
```

授权验收始终使用同一份 `fnox.toml`：

1. 项目权限为读写或只读时，`fnox get DATABASE_URL` 都能读取密钥。
2. 移除项目授权后，下一次执行立即返回 `secret_not_found`。
3. 恢复只读权限后，同一条命令无需修改配置即可重新成功。
4. 吊销机器账户会同时使已有 SDK 会话失效，下一次执行立即返回 HTTP 401。
5. 重新启用机器账户后，不需要修改项目权限或访问令牌即可恢复访问。

## 备份和迁移

- 默认备份范围只包含项目和密钥（及其版本历史）。可选范围包括用户、用户组及成员关系、机器账户、授权策略、审计设置和记录，以及备份目标配置和凭据。“完整实例”预设包含全部持久化范围，可以重建持久化数据库。
- 会话、机器会话、备份任务历史、迁移元数据、SQLite WAL 状态和 `master.key` 永远不会写入归档。
- 手动加密导出使用独立的口令派生 Argon2id 密钥，可在不同 LightBWS 实例之间迁移；导入时使用同一口令。
- 组织密钥文件永远不会写入归档。归档会用一个保存在（加密）归档内的一次性密钥重新加密项目名称和密钥，导入时再用目标实例的组织密钥重新加密。0.2.7 及更早版本的归档在导入时从公开的旧密钥重新加密。
- 机器访问令牌包装的是其所在实例的组织密钥。完整实例恢复只有在目标实例使用来源实例的密钥文件时才保留令牌可用；否则恢复的令牌会被吊销，需要重新创建。
- S3 和 WebDAV 定时快照使用持久化的实例主密钥加密。要在其他实例恢复，请提供来源实例的旧 `master.key`；它只用于解密所选归档，不会替换目标实例的密钥。
- `.lightbws` 归档永远不会包含或同时上传 `master.key`，请单独备份。归档内的备份目标凭据在导入后会使用目标实例的主密钥重新加密。
- 导入的备份目标始终处于停用状态，定时任务也会关闭。请逐一检查并测试目标地址，再显式启用。如果目标实例未开放明文能力，导入的明文目标会转换为主密钥加密。
- 默认禁止明文归档。只有设置 `LIGHTBWS_ALLOW_PLAINTEXT_BACKUPS=true` 后，界面才允许为单次导出或单个备份目标显式选择明文；已有和新建目标仍默认加密。明文文件使用 `.plain.lightbws` 后缀，界面会要求二次确认。
- 明文归档导入时不需要口令或 `master.key`。如果包含完整实例范围，同样可以重建持久化数据库，但任何能读取该文件的人都能直接读取其中的密钥和凭据。
- 远程凭据使用 AES-256-GCM 加密保存在 SQLite 中，API 永远不会返回这些凭据。
- 备份地址必须使用 HTTPS，并且只能解析到公网 IP；设置 `LIGHTBWS_ALLOW_PRIVATE_BACKUP_TARGETS=true` 后也允许私有网络。程序禁用重定向以降低 SSRF 风险。
- S3 上传使用 AWS Signature Version 4，对象键的每一段都会进行百分号编码，因此包含空格或符号的前缀也能正确签名。WebDAV 上传会先创建所需目录，再使用 `PUT` 上传。单次上传最长可用十分钟。
- 导出快照在事务中保持一致，明文大小限制为 64 MiB，以控制内存占用。

## 集成

- [官方 SDK](https://github.com/bitwarden/sdk-sm)
- [BWS CLI](https://github.com/bitwarden/sdk-sm/tree/main/crates/bws)
- [Fnox Bitwarden Secrets Manager provider](https://fnox.jdx.dev/providers/bitwarden-sm)
- [Bitwarden Secrets Manager 帮助文档](https://bitwarden.com/help/secrets-manager-overview/)
- [fail2ban](docs/fail2ban.md)：每次被拒绝的 Web 或 SDK 登录都会记录客户端地址，`contrib/fail2ban` 提供现成的过滤器和 jail。

## 开发

```bash
npm --prefix web ci --ignore-scripts
npm --prefix web run dev

# 在另一个终端执行
LIGHTBWS_ADMIN_USERNAME=admin \
LIGHTBWS_ADMIN_PASSWORD=development-password \
cargo run
```

Vite 会将 `/api` 代理到 `127.0.0.1:8080`。发布构建需要前端包，因为它通过 `rust-embed` 嵌入二进制：

```bash
npm --prefix web run build
cargo build --release
```

无需启动服务器即可检查 SDK 演示：

```bash
cargo check --manifest-path demo/sdk-demo/Cargo.toml
```

## 测试

发布门禁会执行前端类型检查、单元测试和生产构建，Rust 格式检查、Clippy、全目标测试和 release 构建，SDK 演示编译检查，工作流验证，以及依赖安全审计：

```bash
npm --prefix web ci --ignore-scripts
npm --prefix web run typecheck
npm --prefix web run test:ci
npm --prefix web run build
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
cargo build --locked --release
cargo check --manifest-path demo/sdk-demo/Cargo.toml
actionlint .github/workflows/*.yml
cargo audit
npm --prefix web audit
```

运行时验收还会覆盖官方 Rust SDK 的创建、读取、列表和删除往返流程，`bws` 与 Fnox 通过 HTTPS 按项目读取密钥，使用 `agent-browser` 检查管理员与普通成员权限、审计清理、浏览器控制台，以及全部 Astryx 主题下的 Axe 无障碍扫描。

## 发布

`main` 通过 CI 后，推送 `vX.Y.Z` 语义化标签会启动两个发布工作流。Release 工作流会校验所有包版本、重新运行完整测试套件、构建各平台归档并创建 GitHub Release；Docker 工作流则并行构建两个架构的镜像，全部成功后将版本号、主次版本、`latest` 和提交 SHA 标签发布到 GHCR 与 Docker Hub。

```bash
git push origin main
git tag -a v0.2.7 -m "LightBWS v0.2.7"
git push origin v0.2.7
```

如果发布标签后遇到托管 Runner 退役，可先更新发布工作流，再针对原标签补发，无需移动标签：

```bash
gh workflow run release.yml --ref main -f tag=v0.2.7
```

补发任务会校验标签对应的包版本，并将全部构建固定到该标签解析出的源码提交；压缩包名称和 Release 仍使用所选标签。

发布前会再次核对原标签，不额外传入旧版 `target_commitish`，避免触发不必要的工作流写入权限要求。

Docker 工作流会在 GitHub 原生 Runner 上分别构建 `linux/amd64` 和 `linux/arm64`，再将相同的多架构标签发布到 `ghcr.io/ca-x/lightbws` 和 `docker.io/czyt/lightbws`。仓库或组织需要提供 `DOCKERHUB_USERNAME` 和 `DOCKERHUB_TOKEN` 两个 secret；缺少它们时，Docker 工作流会在第一步失败，不发布任何内容。

GHCR 工作流（`.github/workflows/ghcr.yml`）不需要额外的 secret。每次推送到 `main` 或推送 `vX.Y.Z` 标签时，它会先运行完整的 CI 检查，只有全部通过才构建两个架构并发布 `ghcr.io/<owner>/<repo>`：`main` 发布 `:main` 和 `:sha-<短 SHA>`，标签发布 `:X.Y.Z`、`:X.Y`、`:latest` 和 `:sha-<短 SHA>`。

每个发布压缩包包含二进制、两种语言的 README 和许可证，并提供独立的 SHA-256 校验文件。前端文件已经嵌入二进制。
