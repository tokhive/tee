# 部署与更新 TEE：运维移交手册

本文是移交给运维的手册：开头的 TL;DR 是一次升级要执行的完整命令，其后是从零部署的四件事——造信任根、造证书、打镜像、起机密实例，最后说明每次发版怎么留记录。读者不需要读过本仓库的其它文档，但需要一台 Linux 构建机和 AWS 权限。

适用范围：双机部署，一台普通机器跑 Hub（仓库 `tokhive-hive`），一台 SEV-SNP 机密实例跑 TEE。本仓库只交付 TEE 侧；Hub 的代码与进程管理在另一个仓库。

## TL;DR：更新已有部署（Hub 与 TEE 都在跑）

只升级到新镜像时读这一节就够；从零部署跳过它，从 §1 开始。本节不涉及造密钥、造 CA，也不涉及签名与 Release。

**一、在构建机**（当初打包、留有 `cloudtest/bin/bundles/` 与 `cloudtest/snp/.certs/` 的那台 Linux）：

```bash
git fetch && git checkout <本次要发布的源码 commit A>
git status --short                     # 源码应已提交：未提交的源码会让 record 以 source_dirty 拒绝（密钥、证书、docs 不计入）
cd cloudtest/snp
./crosshost.sh build                   # 约 10-18 分钟；记下输出的 snp-app:<sha256>
```

`cloudtest/.env` 里这两项必须与生产一致，`up` 从它继承：

```text
TOKENHIVE_RELAY_KEY=<必须等于 Hub 的 HIVE_RELAY_KEY，不要留默认值>
TOKENHIVE_TEE_INSTANCE_PROFILE=tokenhive-tee-logs
```

**二、起新 TEE，旧机保留**：

```bash
TOKENHIVE_TEE_TIMING=summary \
  ./crosshost.sh up --tee-only --new --host-ip <Hub 私网 IP>
```

新实例的私网 IP 在 `up` 输出的 `-> instrumentation endpoint http://<ip>:18092/timing` 一行，也在 `cloudtest/crosshost.json` 的 `tee.private_ip`；`tee.app_hash` 同时被写成本次构建的摘要。

**三、验收新 TEE，登记并发版**：

```bash
./crosshost.sh verify                                  # 串口 attestation + 进程日志
curl http://<新 TEE 私网 IP>:18092/timing              # 在 Hub 机或同一安全组内执行
./crosshost.sh record --environment production --application-id 'snp-app:<新摘要>'
```

`record` 之后是 tag、清单签名和发布 Release，见 §8 末尾与 `docs/release-publishing.md`。**Release 发布后再切 Hub**：正式版 Bee（v0.0.14 起）只信任最新 Release 签名清单里 `production` 当前启用的镜像，先切 Hub 会让 Bee 在 Release 发布前无法向新 TEE 加密凭据。

**四、在 Hub 机改三行并重启**（`/etc/tokhive/hive.env`）：

```text
HIVE_TEE_ENDPOINT=https://<新 TEE 私网 IP>:18090
HIVE_TEE_EXPECTED_APP=snp-app:<build 输出的摘要>
HIVE_RELAY_ALLOWED_CIDRS=<新 TEE 私网 IP>/32
```

```bash
sudo systemctl restart tokhive-hive
journalctl -u tokhive-hive -n 100      # 应出现 attestation 通过、relay 建立
```

若本次改动了 `policy/`、协议或回执字段，Hive 二进制要一起换（按 Hive 仓库 `docs/operations.md` 的「升级与回滚」）。`HIVE_TEE_CLIENT_CERT`／`HIVE_TEE_CLIENT_KEY`、`HIVE_RELAY_KEY` 不变；R 没有轮换就不动 `HIVE_TEE_RELEASE_PUBLIC_KEY`。

Release 发布后尽快切 Hub：清单里旧镜像已经停用，Bee 刷新清单（缓存 10 分钟）后不再向旧 TEE 加密凭据，会重试到 Hub 切换为止。

**五、回收旧机**：

```bash
./crosshost.sh down --superseded --dry-run
./crosshost.sh down --superseded                       # 确认 Hub 已切过去，再删旧机
```

三条命令之外、最容易踩空的前提：

1. **relay key 两边必须相同。** TEE 的 user-data 用 `TOKENHIVE_RELAY_KEY`，Hub 用 `HIVE_RELAY_KEY`；不一致时实例健康、日志正常，只是永远不建立 relay。
2. **Hub 必须在同一个 VPC／安全组内。** `crosshost.sh` 自建 VPC/SG，18085/18090/18092 只对同组成员放行；`--host-ip` 给的是私网地址，组外打不通。
3. **旧机不能先删。** 顺序只能是「起新 → 改 Hub → 删旧」；`up` 在任何路径上都不终止实例。

## 0. 先理解三套材料，别混

| 材料 | 内容 | 谁在用 | 生成次数 |
| --- | --- | --- | --- |
| Secure Boot 信任根 | `PK.key`、`KEK.key`、`R.key` 及对应证书/ESL/`aws-uefi-data.b64` | 固件验 UKI 签名；Hub 验固件事件日志 | 一次 |
| mTLS 证书 | `hub-ca`、`hub-cert/key`、`mp-ca`、`mp-cert/key` | TEE 验 Hub 客户端证书；TEE 验 mock provider | 一次 |
| 白名单 | `policy/whitelist.json` → `policy.cbor` | TEE 逐请求执行；Hub 按同一份字节准入 | 每次改规则 |

两条不可逆的线，先记住：

1. **mTLS 的 CA 只生成一次。** 它被烘进 AMI 的 bundle（`/run/bundle/mtls/hub-ca.pem`），之后重建 CA 会让已注册的 AMI 静默失效。
2. **R 轮换必须同时换 Hub 侧的公钥。** 生产 Hub 从部署方给它的文件或外部配置读那把公钥，本仓库管不到它。只换镜像不换 Hub 的配置，attestation 一定被拒。

## 1. 构建机与云前置

构建机：Linux amd64，能跑 Docker。以下命令以 Ubuntu 为例：

```bash
sudo apt-get update
sudo apt-get install -y openssl efitools docker.io qemu-utils python3-venv
# 另需：AWS CLI v2、Go 1.27.4+、GNU tar

# uefivars 装进独立 venv，再软链到 /usr/local/bin。
# Ubuntu 24.04 的系统 Python 受 PEP 668 保护，直接 pip install 会被
# externally-managed-environment 拒绝；装到用户目录又常常因为
# ~/.local/bin 不在 PATH 而找不到命令。
sudo python3 -m venv /opt/uefivars
sudo /opt/uefivars/bin/pip install -q uefivars
sudo ln -sf /opt/uefivars/bin/uefivars /usr/local/bin/uefivars
uefivars --help >/dev/null && echo "uefivars ok"
```

如果已经跑过 `pip install uefivars` 但 `command -v uefivars` 为空，先定位它装到哪：

```bash
python3 -m pip show -f uefivars | grep -E 'Location|bin/'
```

脚本在 `~/.local/bin` 时把该目录加进 PATH（`export PATH="$HOME/.local/bin:$PATH"`）即可；若报 `externally-managed-environment`，说明被 PEP 668 拦下，按上面的 venv 方式重装，不要用 `--break-system-packages` 绕过。

确认 Docker 可用（构建要在容器里做 UKI 组装）：

```bash
docker info
```

AWS 侧：

- 区域用 `eu-west-1`（`cloudtest/config.py` 的 `DEFAULT_REGION`）。
- 实例类型用 `c6a.large`。代码默认值是 `m6a.large`，**必须在 `cloudtest/.env` 显式覆盖**，否则会按默认值起机。
- 执行身份附加 `cloudtest/snp/iam/aws-snp-policy.json`。若用 IAM 用户：

```bash
aws iam put-user-policy --user-name <你的用户> --policy-name TokenHive-SNP-Test \
  --policy-document file://cloudtest/snp/iam/aws-snp-policy.json
```

- VM Import 服务角色 `vmimport` 只需建一次：

```bash
aws iam create-role --role-name vmimport \
  --assume-role-policy-document file://cloudtest/snp/iam/vmimport-trust-policy.json
aws iam put-role-policy --role-name vmimport --policy-name vmimport \
  --policy-document file://cloudtest/snp/iam/vmimport-role-policy.json
```

配置文件（两份都不进版本库）：

```bash
cp deploy/.env.example deploy/.env
cp cloudtest/.env.example cloudtest/.env
```

`deploy/.env` 至少写：

```text
AWS_SNP_REGION=eu-west-1
GCP_PROJECT=placeholder          # AWS 路径不用于构建，但脚本要求非空
```

`cloudtest/.env` 至少写：

```text
TOKENHIVE_USER=<唯一值，例如你的名字>
TOKENHIVE_REGION=eu-west-1
TOKENHIVE_INSTANCE_TYPE=c6a.large
```

`TOKENHIVE_USER` 没有默认值，留空会直接拒绝运行；它同时是删除安全边界的另一半（`user` tag），不能随便填。

## 2. 从零造 Secure Boot 信任根

**只在还没有任何 AMI 时做这一步。** 一旦有镜像在跑，轮换 R 就要连同 Hub 一起重编（见 §12）。

所有命令在 `deploy/secure-boot/` 内执行：

```bash
cd deploy/secure-boot

for k in PK KEK R; do
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out $k.key
  chmod 600 $k.key
  openssl req -new -x509 -key $k.key -out $k.crt.pem -sha256 -days 3650 \
    -subj "/CN=TokenHive $k"
  openssl x509 -in $k.crt.pem -outform DER -out $k.crt.der
  openssl pkey -in $k.key -pubout -out $k.pub.pem
  cert-to-efi-sig-list -g "$(cat GUID.txt)" $k.crt.pem $k.esl
done

# R 是 db 里的签名者，Hub 的验证锚就是它的公钥
cp R.pub.pem ../../shared/secure_boot_release_pub.pem
```

`GUID.txt` 沿用仓库固定值，不要重新随机：变量身份变了，事件日志里的条目也跟着变。

**密钥材料不必进仓库。** 生产 `R.key` 不交给开发人员，开发自己造的试验用密钥也不应该塞进版本库。这套材料只要求"同一把钥匙"，不要求被提交：`deploy/secure-boot/` 与 `shared/secure_boot_release_pub.pem` 留在生成它的机器上就能构建。真正需要跨机器交付的是**公钥**——Hub 侧以文件或外部配置持有它（Hive 仓库负责读取），部署时把它指向 AMI 里那把 R。

**一致性校验**：`deploy/secure-boot-check.sh` 比对整套材料的 DER SPKI sha256——`R.key`（若在本机）、`R.crt.pem`、`R.crt.der`、`R.pub.pem`、`shared/secure_boot_release_pub.pem`，任何一处不同就失败；它还会检查 `R.esl` 里确实装着当前 `R.crt.der`（漏跑 `cert-to-efi-sig-list` 会在这里被拦下）。`snp-build.sh` 在构建前跑它，所以半套轮换到不了镜像里；它不检查 git 状态，脏工作区里的试验密钥照样能构建。`aws-uefi-data.b64` 是 AWS 自己的容器格式，脚本不解析它，重建后仍按下一节用 `uefivars -i aws -o json` 人工确认。

生产 Hub 用的是**它自己那份公钥文件**（见 `README.md` 的 `SetReleasePublicKeyPEM`），不是本仓库的 `shared/` 副本。核对两者是否同一把钥匙：

```bash
./deploy/secure-boot-check.sh --release-pem /etc/hive/release-key.pem   # 路径按实际部署
```

只想看两把公钥是否同一把：

```bash
openssl pkey -pubin -in R.pub.pem -outform DER | openssl dgst -sha256
openssl pkey -pubin -in ../../shared/secure_boot_release_pub.pem -outform DER | openssl dgst -sha256
```

两行必须相同。不同就直接停：Hub 会在运行期以 `event log does not prove an R-only post-separator Secure Boot policy` 拒绝 TEE。

最后重建 UEFI 变量存储：

```bash
# 有旧 store 就以它为容器；没有就用发行版的 OVMF_VARS.fd（路径随包而异）
if [ -f aws-uefi-data.b64 ]; then
  uefivars -i aws -o edk2 -I aws-uefi-data.b64 -O vars.fd
else
  cp /usr/share/OVMF/OVMF_VARS.fd vars.fd
fi

# -i aws / -o aws 内部自己处理 base64：输入输出都是 .b64 文本。
# 不要再 base64 -d，也不要再 base64 -w0，否则会二次编解码。
uefivars -i edk2 -o aws -I vars.fd \
  --PK PK.esl --KEK KEK.esl --db R.esl -O aws-uefi-data.b64
```

命令应打印 `Replacing PK` / `Replacing KEK` / `Replacing db`。想再确认，跑 `uefivars -i aws -o json -I aws-uefi-data.b64`，输出里应只有 PK、KEK、db 三条变量。

`--PK/--KEK/--db` 会覆盖这三个变量。从零部署三份都用新 ESL；只轮换 R 时，PK/KEK 用原值。

私钥保管：

- `PK.key`、`KEK.key`、`R.key` 只存离线密钥库，至少两份、不同介质。
- 证书、`.crt.der`、`.pub.pem`、`.esl`、`GUID.txt`、`aws-uefi-data.b64` 是公开材料，留在仓库。
- `R.key` 是发布签名私钥，丢了就造不出同身份的新镜像；没泄露就没有安全问题，但恢复要轮换 R 并重编 Hub（见 §12）。

## 3. 从零造 mTLS 证书

在仓库根执行：

```bash
go run ./cloudtest/snp/gencerts cloudtest/snp/.certs
```

生成六个文件：

```text
hub-ca.pem  hub-cert.pem  hub-key.pem     # Hub ↔ TEE 的 mTLS 身份
mp-ca.pem   mp-cert.pem   mp-key.pem      # mock provider 的 TLS 身份
```

两个 CA 会随 bundle 进 AMI；`hub-key.pem`、`mp-key.pem` 是秘密。**这一套只生成一次**，生成后立刻备份 `.certs/`。之后任何重建都不能删掉它再跑 `gencerts`：新的 CA 和已注册 AMI 里的旧 CA 对不上，TEE 会拒绝 Hub 的客户端证书。

如果确实要轮换 CA，做法是重造 `.certs/`、重打 AMI、重部署 Hub，三者一起换，不能只换一边。

## 4. 白名单

唯一来源是 `policy/whitelist.json`。构建时 `crosshost.sh build` 的 `ensure_policy` 会跑：

```bash
go run ./cmd/tee -emit-policy-dir <目录>
```

把文档转成 `policy.cbor` 再打进 bundle。白名单被 loader 一起测量，所以**改白名单等于改镜像**：`snp-app:` 摘要会变，Hub 的 `-expected-app` 也要跟着改。TEE 内没有运行期改写白名单的路径。

## 5. 构建 bundle 与 AMI

先提交代码，再构建。bundle 摘要包含 vcs revision，脏工作区会让摘要不可归属：

```bash
git status --short          # 应为空
cd cloudtest/snp
./crosshost.sh build        # 约 10-18 分钟
```

本地的密钥材料不计入这个要求：`deploy/secure-boot/` 与 `shared/secure_boot_release_pub.pem` 改没改都不影响构建，`build` 也从不替你提交它们（§2）。

如果 `snapshot.ubuntu.com` 经代理大量 502，先在 `deploy/.env` 设 `SNP_APT_MIRROR=aliyun` 重跑；它只影响基础镜像的构建源，不改信任根与 bundle 摘要。生产可复现构建应切回 `snapshot`。

构建做的事：

1. 校验 Secure Boot 整套材料是同一把钥匙（§2，不涉及 git）；
2. 生成/复用 `.certs/` 与 `policy.cbor`；
3. `pack.sh` 打确定性 bundle（文件排序、owner/group 固定、mtime 固定为 `2025-01-01`）；
4. `snp-build.sh` 在 Docker 里组装两层镜像，用 `R.key` 签 UKI，注册 AMI；
5. `run.sh build` 交叉编译 `hub`、`agent`、`mockprovider`、`tee`。

产出四样，全部要记录：

```text
snp-app:<sha256>                     # 应用身份，Hub 必须 pin
cloudtest/bin/bundles/<sha256>.tar   # 与摘要对应的归档，deploy 要靠它取白名单
AMI snp-tokenhive（带 snp-app 标签） # 起机用
cloudtest/bin/{hub,agent,mockprovider,tee}
```

构建日志里的 `AMI <id> (snp-tokenhive) registered` 是成功标志。

## 6. 启动 TEE（双机：Hub 在另一台机器）

首次起机：

```bash
cd cloudtest/snp
TOKENHIVE_TEE_TIMING=summary \
  ./crosshost.sh up --tee-only --host-ip <Hub 私网 IP>
```

- `--tee-only`：只起机密实例，不创建普通主机、不起 Hub。
- `--host-ip`：Hub 的**私网**地址（TEE 视角）。省略会落到占位 relay，任务永远发不出去。
- `--new`：只在换机时加。它会让旧实例保留为 `superseded`，新实例起来后再回收；首次起机不需要。
- `TOKENHIVE_TEE_TIMING=summary`：每 30 秒一行聚合，适合长期运行。`full` 是逐请求一行，只适合有界排查。

起机后，在 Hub 侧改三项并重启：

```text
HIVE_TEE_ENDPOINT=https://<TEE 私网 IP>:18090
HIVE_TEE_EXPECTED_APP=snp-app:<构建输出的摘要>
HIVE_RELAY_ALLOWED_CIDRS=<TEE 私网 IP>/32
```

重启方式按 Hub 仓库的实际部署；当前部署是 `systemctl restart tokhive-hive`。改文件不重启不生效。

这三项之外的匹配关系写错时，实例看起来完全健康，只是握手或 relay 永远不成立：

- **relay key**：`up` 注入 TEE user-data 的 `TOKENHIVE_RELAY_KEY`（取自 `cloudtest/.env`，缺省 `xhost-relay-key`）必须等于 Hub 的 `HIVE_RELAY_KEY`。缺省值只用于本机闭环，生产必须显式设置。
- **网络位置**：Hub 必须在 `crosshost.sh` 自建的那个 VPC／安全组内。18085/18090/18092 只对同组实例放行，`--host-ip` 是私网地址，组外不通。
- **R 公钥**：只有轮换过 R 才需要改 `HIVE_TEE_RELEASE_PUBLIC_KEY`（Hub 读的那份 R 公钥，见 §12）。

验收：

```bash
./crosshost.sh verify
# 从 Hub 机或同一安全组内执行；18092 只对组内成员放行
curl http://<TEE 私网 IP>:18092/timing
```

串口应出现：

```text
Memory Encryption Features active: AMD SEV SEV-ES SEV-SNP
SEV: SNP running at VMPL0
secureboot: Secure boot enabled
Loaded X.509 cert 'TokenHive R: ...'
extended PCR 8 with app_sha256
app pid=<n> uid=65532 broker pid=<n>
```

Hub 日志应出现 attestation 通过、`expected-app` 匹配、relay 建立。

## 7. 换机（零停机）

顺序不能反：先起新机，再改 Hub，最后删旧机。反了就是 Hub 指向死地址。

```bash
# 1) 起新 TEE，旧机保留
TOKENHIVE_TEE_TIMING=summary \
  ./crosshost.sh up --tee-only --new --host-ip <Hub 私网 IP>

# 2) 改 Hub 三项并重启，确认新 TEE 可用

# 3) 只回收被 `--new` 标记为 superseded 的旧机
./crosshost.sh down --superseded
```

`up --new` 会把新实例自带的 `snp-app` 标签写回 `crosshost.json` 的 `tee.app_hash`，所以第 2 步的 `HIVE_TEE_EXPECTED_APP` 以构建输出或该字段为准，不要沿用旧值。relay key 与 instance profile 的要求同 §6：key 不一致或 Hub 不在同一安全组时，起机、串口、attestation 都正常，只有 relay 建不起来。

`down --superseded` 会先确认当前 TEE 已记录且在运行，再按记录逐个核对双 tag；它从不按 tag 枚举。Hub 是否真的切过去了，它看不到，所以删旧机前必须人工确认。

## 8. 记录每次发版

环境开始服务某个构建之后，把这件事记一笔；`production` 例外，在新 TEE 部署并验收后、切 Hub 之前登记，因为正式版 Bee 要从签名清单里看到它才信任它（见第 7 节 TL;DR 与 `docs/release-publishing.md` 第七节）。手工跑一次 `record`：`build`、`up`、`deploy` 都不调用它，没在某个环境真正服务过的构建不会进历史。记的是期望；写早一步，就是一句没人核对过的话。

```bash
cd cloudtest/snp

# 测试版：身份取 crosshost.json 里本机最后起的构建
./crosshost.sh record --environment staging

# 生产版：默认沿用测试版当前启用的那个构建
./crosshost.sh record --environment production

# 来源没登记过、或要记另一个构建时，才显式给身份
./crosshost.sh record --environment production --application-id 'snp-app:<sha256>'
```

一条命令做三件事：`release` 按摘要登记被测量的 bundle，`activate` 标记该环境在跑它，最后 `git commit --only releases/catalog.json`。提交只含这一个文件，已暂存的其它改动不会被卷进来，密钥材料也不会被带上；推送留给人工决定。

生产版的默认来源是 `staging`：本机从不启动生产机，而生产跑的就是测试版验证过的那个构建。要换来源用 `--from <环境>`，它读的是清单里已有的记录，所以那个环境必须先登记过。

在打包并起机的那台机器上跑：它要用 `cloudtest/bin/bundles/<sha256>.tar` 与同名 `.tar.build.json` 侧车重算哈希并取来源、策略哈希，缺任何一样都只能重新 `build`。分支上没有 `releases/catalog.json` 会被直接拒绝，先换到带着它的分支。

环境名只接受 `staging` 与 `production`，与 Hive 页面读的导出视图同名；拼成 `prod` 不会报错，只会另起一段没人看的历史。

**当前清单里只有 `production`，没有 `staging`。** 所以上面那条「生产版默认沿用测试版」在这里会以 `record: staging has no active release to copy` 失败。第一次登记必须显式给身份：

```bash
./crosshost.sh record --environment production --application-id 'snp-app:<sha256>'
```

先补一条 `staging` 也能让默认值恢复可用，但那会凭空多出一段 staging 历史；只有真的在 staging 跑过才该记。

```bash
./crosshost.sh record --environment staging --dry-run     # 只打印解析结果，不写文件
./crosshost.sh record --environment staging --no-commit   # 写清单但不提交，diff 自己看
```

不想留下提交，就用上面两条里的任意一条；完全不想记录就别跑 `record`，其余流程不受影响。清单的字段、只追加规则与 `validate` / `export` 的用法见 `docs/tee-release-catalog.md`。

`record` 只登记并提交 `releases/catalog.json`，**不签名、不打 tag、不建 Release**。声明这条记录已发布的 tag、草稿 Release 与 `catalog.json.sig` 见 `docs/release-publishing.md` 第三、五、六节。

## 9. 拆除与安全边界

```bash
./crosshost.sh down --dry-run     # 只列出会删什么
./crosshost.sh down --tee-only    # 只删 crosshost.json 记录的那台 TEE
./crosshost.sh down --superseded  # 只删换机遗留的旧机
```

**不要跑裸 `down`。** 它按 `tokenhive-TEE: true` 与 `user: <值>` 删除该用户名下所有 cloudtest 实例；如果 Hub 也带同一组 tag，它会一起消失。Hub 独立部署时永远用 `--tee-only`。

## 10. 交接清单

| 物品 | 位置 | 性质 | 交接要求 |
| --- | --- | --- | --- |
| `PK.key` / `KEK.key` / `R.key` | `deploy/secure-boot/` | 秘密 | 离线密钥库，两份异地；绝不进 git |
| PK/KEK/R 证书、ESL、`GUID.txt`、`aws-uefi-data.b64` | 同上 | 公开 | 随仓库交接；`R.crt.pem`／`R.pub.pem` 还作为 Release 附件发布 |
| `shared/secure_boot_release_pub.pem` | `shared/` | 公开 | 必须与 `R.pub.pem` 同 SPKI；是编译期锚点，不是生产 Hub 的信任来源 |
| `cloudtest/snp/.certs/` | `.certs/` | 含秘密 | 备份；CA 只此一份 |
| `cloudtest/bin/bundles/<digest>.tar` | `bin/bundles/` | 公开 | 保留与在跑 TEE 匹配的那份 |
| `cloudtest/crosshost.json` | `cloudtest/` | 状态 | 含 `tee.app_hash`、实例 ID，随部署保留 |
| `deploy/.env`、`cloudtest/.env` | 各自目录 | 含秘密 | 密码库；不入库 |
| AMI ID + `snp-app` 标签 | AWS | 状态 | 记下 AMI ID；`snp-app` 摘要用 `record` 落进 `releases/catalog.json`（§8） |

## 11. 验收与排障速查

| 现象 | 先看哪里 | 结论 |
| --- | --- | --- |
| Hub 拒 TEE，`R-only ... policy` | `./deploy/secure-boot-check.sh` + Hub 侧公钥文件 | 镜像里这套材料不同源（脚本会指出是哪一份），或 Hub 配置里那把公钥不是这把 R；Hub 拒信里的 `releaseKey=` 是它自己那把的指纹 |
| `up` 报 `carries no snp-app tag` | AMI 标签 | 镜像不是本流水线注册的，重建 |
| `deploy` 报 `no archived bundle` | `bin/bundles/` | 该摘要的归档丢了；重建或重新 `up` |
| Hub 报 `attestation does not match` | 串口 `[loader] app_sha256` | 对齐 `crosshost.json` 的 `app_hash` 与 Hub 的 `-expected-app` |
| 上游 TLS 只发 ClientHello | `upstream TLS trust: ... -> N anchors` | `N=0` 说明根没进信任库 |
| 串口被 handshake 错误刷屏 | `cmd/tee/listenerlog.go` | 已折叠为每分钟一行计数；看第一行原因 |
| 一条日志都没有 | 实例是否有 instance profile | 没有 profile 只有串口；挂 `TOKENHIVE_TEE_INSTANCE_PROFILE` |
| attestation 通过，但没有 relay 建立 | 两边 relay key 是否相同 | `up` 注入的 `TEE_RELAY_KEY` 取 `TOKENHIVE_RELAY_KEY`，Hub 读 `HIVE_RELAY_KEY`；不一致时实例健康、日志正常，只是永不建立 relay |
| Hub 连不上 18090 / 18085 | Hub 是否在 `crosshost.sh` 的 VPC／安全组内 | 这两个端口只对同组成员放行，`--host-ip` 的私网地址组外不通 |

## 12. 四条硬约束

1. **R 私钥不进仓库，生产 Hub 用自己那份公钥文件。** 生产 `R.key` 不交给开发人员，试验用密钥也不应该提交，所以本仓库只校验这套材料互相一致（`deploy/secure-boot-check.sh`），不要求它出现在任何 commit 里。仓库中提交的 `shared/secure_boot_release_pub.pem` 只是 `cmd/tee`、`cmd/hub` 的 `//go:embed` 编译期锚点与测试锚，不是生产 Hub 的信任来源。真正的交付物是公钥：部署时把它以文件或外部配置的形式交给 Hub（Hive 的变量名是 `HIVE_TEE_RELEASE_PUBLIC_KEY`，Hub 侧调 `shared.SetReleasePublicKeyPEM` 载入），并保证它就是 AMI 里那把 R。核对方式是 `./deploy/secure-boot-check.sh --release-pem <Hub 的公钥文件>`，或比对 Hub 日志里的 `secure_boot_release_key` 与 `R.pub.pem` 的指纹——对不上时 Hub 会在运行期以 `event log does not prove an R-only post-separator Secure Boot policy` 拒绝 TEE。
2. **换 R = 换镜像 + 换 Hub 的配置。** 本仓库的 `//go:embed` 副本仍然是 `cmd/tee`/测试用 `cmd/hub` 的验证锚，`crosshost.sh build` 末尾会重编它们（`run.sh build`）；生产 Hub 读的是部署方交给它的那份公钥，轮换时两边一起换，顺序反了就会运行期被拒。
3. **CA 只生成一次。** `.certs/` 一旦被烘进 AMI，就不能再跑 `gencerts` 覆盖。轮换要 AMI + Hub 一起重做。
4. **改任何被测字节都要重新 pin。** 代码、白名单、bundle 内证书，任一变化都改 `snp-app:` 摘要。Hub 的 `-expected-app` 与 `crosshost.json` 的 `tee.app_hash` 必须同步更新。

另外两条运行期约束：

- `TEE_EVIDENCE` 必须为 true（默认值）。生产 Hub 没有按 hash 取证据的 fetcher，hash-only 的收据会被判 `invalid_evidence`。
- TEE 同时持有的请求体默认不超过 1024 MiB（按 4 GiB 实例定），超出的大请求回 503 并带 `X-TokenHive-Busy`。换实例规格时用 `TOKENHIVE_TEE_REQUEST_MEMORY_MIB` 调整，最小 116（一个最大请求 52，加上留给小请求的 64），低于它 TEE 拒绝启动；改它不影响应用身份。启动日志里的 `request bodies may hold N MiB of memory at once` 是实际生效值。
- Hub 的执行预算（15m）必须严格大于 TEE 的 `TEE_REQUEST_TIMEOUT`（14m）。TEE 先放弃留下 truncated 收据，Hub 仍可按已交付字节结算；Hub 先放弃就是一条字节已到买家、却什么都结算不了的连接。
