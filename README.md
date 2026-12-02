# 多签金库离线演练（Flask + SQLite + Ed25519）

换人之后，财务需要回答一个问题：**哪些待付单在当前名单下仍然签齐？**
本项目是一个完全离线的演练场：内置 9 把确定性 Ed25519 演练密钥，
用 Flask 提供网页与 JSON API，用 SQLite 留账，覆盖付款提案、换人提案、
当前/未来 nonce 签名、固定门槛计票、同号竞争与失败回滚。

## 一、实现的业务规则

| 需求 | 实现位置与做法 |
| --- | --- |
| 拟付款填收款地址 + 正整数金额 | `service.create_payment`：金额必须是正整数（拒绝 0、负数、小数、布尔），收款地址必须是 32 字节 hex |
| 可提案更换一名签名人 | `service.create_rotation`：校验移出者在任、移入者是内置备用密钥且不在任、新旧不同 |
| 当前与未来 nonce 的提案都能签 | 提案允许 `nonce >= 当前 nonce`；任何内置密钥都可对任意 open 提案签名 |
| 内置 Ed25519 演练密钥 | `app/keys.py` 由标签经 SHA-512 确定性派生 9 把密钥（key1–key9），私钥只存在于进程，不入库 |
| 签名绑定完整提案 | `service.canonical_message` 把 `nonce/类型/payee/amount`（或 `old/new`）拼成规范串，改任一字节验签即失败（有测试） |
| 只有验签通过的在任公钥计入门槛 | `service._valid_in_office_signers` 每次读取都**重新验签**并与当前在任名单求交 |
| 同一公钥只计一次 | 计票按公钥去重；数据库 `UNIQUE(proposal_id, pubkey)` 双保险，重复签名直接报错 |
| 留任者签名继续有效 | 签名行不随换人删除；留任公钥仍在名单内即继续计入，无需重签（有测试） |
| 付款和换人都须签齐 | 两类提案执行前都要求有效在任签名数 `>= threshold`（固定 2） |
| 按入账时的当前 nonce 执行 | `execute_proposal` 校验 `proposal.nonce == state.nonce`，严格按序 |
| 余额不足/校验失败时余额、名单、nonce 照旧 | 全部检查与写入包在单个 SQLite 事务里，任何 `ServiceError` 都回滚（有测试） |
| 成功后 nonce 加一，同号备选失效 | 执行成功后把同 nonce 的其余 open 提案置为 `invalidated`，不可再签或再执行 |
| 换人时待付单仍可补签 | open 状态的提案（含未来 nonce）随时可补签；换人的同号备选才会失效 |
| 生效后网页按新名单筛出已签齐待付单 | 首页"财务视图"与 `GET /api/finance?ready=1` 实时按当前名单重算 |

初始状态：在任签名人 `key1/key2/key3`，固定门槛 **2**，余额 **1,000,000**，nonce **0**。

## 二、目录结构

```
app/
  ed25519.py     # 纯标准库 Ed25519（RFC 8032），无第三方依赖
  keys.py        # 9 把确定性内置演练密钥
  database.py    # SQLite 连接、schema（state/signers/proposals/signatures/ledger/roster_events）
  service.py     # 全部业务规则（框架无关，可单测）
  web.py         # Flask 应用；无 Flask 时自动回退到标准库 WSGI，同一套 handler
  wsgi.py        # gunicorn / python -m 入口
scripts/
  seed_sample.py     # 样例播种（容器首启自动执行，幂等）
  demo_scenarios.py  # 换人/补签交错 + 同号竞争的端到端演练脚本
tests/           # 26 个 unittest（密码学向量、业务规则、HTTP 层）
Dockerfile  docker-compose.yml  docker/entrypoint.sh  requirements.txt
```

## 三、启动方式

### 方式 A：Docker Compose（交付方式）

```bash
docker compose up --build
# 打开 http://localhost:8000
```

- 数据库落在命名卷 `multisig-data` 的 `/data/multisig.db`，重建容器不丢账。
- 首启自动播种样例（`SEED_SAMPLE=1`）：
  - 提案 #1：nonce 0 付款 120,000 → key4，key1+key2 已签，**立即可执行**；
  - 提案 #2：nonce 1 付款 5,000 → key5，仅 key2 签名，等待补签。
- 网页上可：建付款/换人提案、选内置密钥签名、执行、重置演练数据、
  查看在任名单、财务视图、流水账与换人历史。

### 方式 B：无第三方依赖的离线回退

沙箱/内网机器没有 pip / Flask 时，应用自动改用标准库 `wsgiref` 提供
完全相同的路由与页面：

```bash
MULTISIG_DB=./data/multisig.db PORT=8000 python3 -m app.wsgi
python3 -m scripts.seed_sample            # 可选：播种样例
python3 scripts/demo_scenarios.py         # 可选：跑两个端到端场景
```

## 四、HTTP / JSON API

表单（`application/x-www-form-urlencoded`）与 JSON 请求体都支持；
带 `Accept: application/json` 时错误返回 `400 {"ok":false,"error":...}`，
否则 303 跳回首页并带提示。

| 方法与路径 | 作用 |
| --- | --- |
| `GET /` | 财务总览网页（当前名单、已签齐待付单、全部提案、流水、换人历史、密钥目录） |
| `POST /proposals/payment` | 建付款提案 `nonce,payee,amount` |
| `POST /proposals/rotation` | 建换人提案 `nonce,old_pubkey,new_pubkey` |
| `POST /proposals/<id>/sign` | 用内置密钥 `signer=keyN` 签名 |
| `POST /proposals/<id>/external-signature` | 提交外部产生的签名（验签不过即拒） |
| `POST /proposals/<id>/execute` | 签齐且轮到当前 nonce 时执行 |
| `POST /reset` | 清空并恢复初始演练数据 |
| `GET /api/state` `/api/keys` `/api/proposals` `/api/proposals/<id>` `/api/finance?ready=1` `/api/ledger` | JSON 查询 |

## 五、实测结果

### 1. 单元/集成测试（26 个，全部通过）

```
tests/test_ed25519.py  4 tests   OK   # RFC 8032 §7.1 TEST 1–3 精确向量、
                                      # 篡改消息/签名拒签、长消息往返、畸形输入
tests/test_service.py  15 tests  OK   # 见下
tests/test_web.py      7 tests   OK   # 标准库 WSGI 上的表单/JSON/303/400/404
Ran 26 tests ... OK
```

`test_service.py` 覆盖：完整付款流、同公钥不可重复计票、非在任者有效签名
不计票、外部坏签名被拒、签名绑定完整提案、未来 nonce 可签不可执行、
不可低于当前 nonce 建案、**余额不足全量回滚**、输入校验、
**换人/补签交错**、**留任签名跨换人继续有效**、换人本身也要签齐、
**同号竞争备选失效**、付款与换人同号竞争、严格按 nonce 顺序执行、
财务视图按当前名单过滤。

### 2. 端到端场景脚本（真实输出摘录）

`python3 scripts/demo_scenarios.py`：

```
场景 A：换人 与 补签 交错
[初始]   nonce=0 balance=1000000 threshold=2 roster=['key1','key2','key3']
付款提案 #1 (nonce 1) 预先由 key1 签名 -> 1/2
换人提案 #2 执行：key3 离任，key4 上任
[换人生效] nonce=1 roster=['key1','key2','key4']
待付单 #1 换后有效签名=[key1]（留任，继续有效）
离任 key3 补签后有效数仍为 1（不计入）
新任 key4 补签后 valid=2/2 executable=True
[付款执行后] nonce=2 balance=912000

场景 B：同号提案竞争
同号 nonce=0 的两个付款提案 #3、#4 均已签齐 2/2
执行 #3：同号被作废提案=[4]
#4 当前状态=invalidated；再执行 #4 被拒绝
```

### 3. 真实 HTTP 闭环（标准库 WSGI 回退模式，curl 实测）

- 播种后 `GET /api/finance?ready=1` 返回 `[(1, 0, 120000, 2, True)]`；
- 执行 #1 后 `nonce 0→1`、余额 `1,000,000→880,000`；
- 仅 1 签的 #2 执行被拒：`only 1 valid in-office signature(s); threshold is 2`；
- 金额 0 被拒：`amount must be a positive integer`；
- 超额（10⁹）提案签齐后执行被拒，**nonce 与余额保持 1 / 880,000 不变**；
- 伪造外部签名被拒：`signature verification failed`。

## 六、余项与边界说明

1. **Docker 未在本沙箱实跑**：环境没有 Docker daemon / pip，因此
   `Dockerfile` 与 `docker-compose.yml` 已交付但未在此处构建；已用与容器内
   相同的 `app.wsgi` 应用对象在标准库 WSGI 上做了真实 HTTP 实测，
   Flask 分支与回退分支共用同一套 handler 与模板。
2. **纯 Python Ed25519 性能**：为满足"零第三方依赖也能跑"，`ed25519.py`
   是纯标准库实现，单次标量乘法约毫秒级，测试套件约需 2–3 分钟；
   生产强度应换用 `cryptography`/`pynacl`（接口已隔离，替换面很小）。
   正确性由 RFC 8032 官方向量、群律一致性与异钥拒签共同保证。
3. **演练性质**：密钥是确定性派生的公开演练密钥，**不可用于真实资产**；
   收款地址仅做 32 字节 hex 格式校验，不做链上地址校验。
4. **并发**：SQLite 单库 + 单 gunicorn worker（4 线程），执行类操作靠
   写事务串行化；高并发竞争同号提案时后到者会因状态已变而回滚报错。
5. 换人只允许换成内置备用密钥（演练约束）；外部公钥可通过
   `external-signature` 接口提交签名参与验签路径验证。
