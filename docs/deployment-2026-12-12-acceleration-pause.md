# 2026-12-12 暂停加速恢复源站与 ai.shifuf.com 证书排查

## 原因

域名详情中的暂停操作先暂停 EdgeOne，再根据前端 `restorable` 标记决定是否恢复 DNS。缺少原始记录快照时跳过恢复；恢复请求失败或返回 `needsRestoreInput` 时也未向用户说明，最终仍提示 DNS 已恢复。

恢复窗口还存在后续提交问题：后端返回的 `currentRecord` 不含加速元数据，编辑表单把“加速开关未改变”当成无需提交，遗漏用户填写的源站记录。

## 修复

- 暂停成功后始终请求恢复 DNS，使用当前 DNS 凭证。
- 仅在服务端确认 `restored` 且返回记录后提示恢复成功。
- 缺少快照时打开源站恢复窗口；恢复失败时明确说明加速已暂停而 DNS 恢复失败。
- 刷新加速及 DNS 状态，刷新失败时提示并解除操作中的状态。
- 恢复表单每次打开时初始化恢复状态，提交用户填写的原始类型与值。
- 更新暂停按钮的说明，保持界面提示与实际流程一致。

## ai.shifuf.com 实际排查和恢复

EdgeOne 的该加速域名处于 `offline/paused`，配置源站为 `175.178.69.4`，有效的云端证书已绑定且状态为 `deployed`。DNS 当时仍为 `CNAME ai.shifuf.com.eo.dnse2.com.`。

使用正确 SNI 连接两个旧加速节点，均返回 `*.cdn.myqcloud.com`，证书不覆盖该域名，HTTP 返回 TencentEdgeOne 418。

宝塔已安装本项目的 `dnspanel_ssl` 插件；该站点 Nginx 使用 `/www/server/panel/vhost/cert/ai.shifuf.com/fullchain.pem`。源站实际返回有效的 Let's Encrypt `*.shifuf.com` 证书，有效至 2027-02-12 11:00:47 UTC，HTTPS 域名验证通过，页面返回 302 到 `/login`。

按暂停后恢复源站的要求，通过现有面板恢复接口把 DNSPod 区域 `97991783` 的记录 `2231477918` 恢复为 `A 175.178.69.4`，TTL 600；重新读取供应商记录确认成功，EdgeOne 保持暂停。

恢复后 Cloudflare、Google、阿里 DNS 均返回新 A 记录；2026-12-12 02:30:51 CST 对两台权威 NS 的 10 个 IPv4 地址直接查询，10/10 返回新 A 记录。此前旧 CNAME 已从抽查的权威节点消失。本机系统解析器仍曾命中旧加速地址，剩余缓存到期后才会使用新记录。

## 验证和部署

- `npm test`：82/82 通过，包含 6 个暂停恢复用例和实际编译组件的恢复提交及重复打开用例。
- 独立只读审查：无剩余阻塞问题，相关 10 项测试独立运行通过。
- `npm run build`：类型检查和生产构建成功；Vite 提示入口包超过 500 kB。
- 上传 3 个组件及页面源码和 65 个构建文件，共 68 个文件；服务器及公网全部构建文件 SHA-256 与本地一致。
- 保留挂载目录，先发布资源，最后替换入口；前后端容器保持 `healthy`。
- 配置及 ACME 文件哈希未变，SQLite 完整性检查为 `ok`。
- 回滚文件：`/www/wwwroot/DNS/.deploy-dns-pause-20261212-1797013895/rollback`。

当前入口脚本 `assets/index-D5zFPFiI.js`，域名详情脚本 `assets/DomainDetailPage-BKfZDFG4.js`。
