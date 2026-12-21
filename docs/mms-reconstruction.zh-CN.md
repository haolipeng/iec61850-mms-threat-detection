# IEC 61850 MMS 离线重建抓包

从仓库根目录执行以下命令，可用 Python 3.11 及标准库从本地数据生成全量 PCAP 与主对照表。需要完整 Git 历史中的 bcc71fb 提交。

```sh
python src/utils/reconstruct_pcap.py rawdata/pcap
```

重建产物集中在 [rawdata/pcap/](../rawdata/pcap/)。下文命令均从仓库根目录执行。预览和标记子表与抓包放在一起，解析对照表、异常清单和 Wireshark 配置保存在该目录的 `mms-full.zip` 内。

直接用 Wireshark 打开 [mms-reconstructed.pcap](../rawdata/pcap/mms-reconstructed.pcap)。若只看到 PRES，按下文配置表示层上下文。双击 [preview.html](../rawdata/pcap/preview.html) 可离线查看 132 个示例包，包括 105 条攻击标记记录。预览页中的数据来自本包内的全量 PCAP。

## 文件与使用

- `mms-reconstructed.pcap` 为 Ethernet、IPv4、TCP 封装的传统 PCAP，共 708,897 包。时间按用户选定的 UTC+8 解释，源数据未证实采集时区。首个真实观测时间为 2026-02-14 01:39:34.309070，最后一条为 2026-02-16 10:17:55.428548。
- `mms-map.csv` 列出每条记录与包号的关系。packet 从 1 开始，对应 Wireshark 的 frame.number。source_record 从 1 开始，对应全量归一化文件的数据行序号。frame_number 为原导出帧号，末段与行号相差 2。stream_id 保留原始连接标识。
- `attack-map.csv` 仅列出归一化文件中 tag 为 attack 的 105 条报告。监督表的 supervised_final_tag 有另外 118 条 attack，完整对照表保留两列。所有标签只在表中出现，未写入流量。
- `review.csv` 包含序号差异、推定共享段、字节不全、未完成传输及 TShark 异常。可用 fragment_start_record 查找同组分片。raw_offset 从以太网帧起点的 0 开始，raw_length 表示保留的原始字节数。source_tcp_length 为历史导出的 frame_mms_size，指单条记录所关联的传输载荷长度。
- `suricata-report-match.csv` 按报告标识、报告序号、报告内事件时间和操作来源核对标记记录。候选包号列出现多个编号时，不能仅凭报告内容区分重复观察。eve_trigger_packet 为触发输出的包，可能晚于实际报告。
- 目录下的 `reconstruct_pcap.py` 和压缩包内的 `tools/reconstruct_pcap.py` 均为仓库中 `src/utils/reconstruct_pcap.py` 的副本。如需复现，请从仓库根目录执行 `python src/utils/reconstruct_pcap.py rawdata/pcap`。需要本地历史版本 bcc71fb、当前全量 CSV 和监督标签。脚本生成 PCAP 与主对照表，其他文件来自本次离线复核。

## Wireshark 与 TShark

本机使用 TShark 3.6.2。对于缺少表示层协商的连接，请在 Wireshark 独立配置的 PRES 用户上下文表中，将上下文 3 映射到 1.0.9506.2.1。也可将包内的 `config/profiles/MMS/pres_context_list` 放入新的 Wireshark 配置目录。该映射是实验约定。以下命令直接为本次分析指定映射。

```sh
tshark -n -o 'uat:pres_context_list:"3","1.0.9506.2.1"' -r rawdata/pcap/mms-reconstructed.pcap -Y 'mms && frame.number == 1511' -V
```

第 1511 包是源记录 921。可用显示过滤器 `frame.number == 1511` 查看。全部标记报告可从 attack-map.csv 按包号查找。第 269695 与 269700 包的 MMS 原文、序号和确认号相同，后者被 TShark 识别为 TCP 重传。

## 重建内容和局限

1. 来源为 iec61850-mms-artifact 版本 1872163 的归一化捕获记录和标签，历史版本 bcc71fb 提供已对齐的 TCP 序号、确认号和长度。当前 CSV 与 JSONL 表示相同记录。时间、MAC、IP、端口、TTL、窗口、序号、确认号、导出载荷按原记录保留。补齐的 Ethernet、IP、TCP 和 OSI 封装不能证明原始帧的实际字节或分段方式。
2. 428,204 条源记录映射到 428,165 个重建数据包。23 组共 62 行具有相同的时间、端点、序号及确认号，按源顺序放在各自推定的共享 TCP 段中，未删除其中任何报文。处理候选 COTP 分片时保留可见边界。已有会话层字节的两条记录保留原文。
3. 共补充 21 个握手包，标为 synthetic_SYN、synthetic_SYN-ACK 和 synthetic_ACK。握手在每条连接第一条观测前 3、2、1 微秒。对单向连续上报且累计长度超过 8192 字节的时段，在上报后 1 微秒补充无载荷的 synthetic_data_ACK，共 280,711 个。8192 字节是本次重建启发式阈值。模拟包无源行号、标签和 MMS 载荷。不要将模拟确认用于估计现场往返时延或真实包速率。
4. 7 条非首分片可用字节比历史传输长度扣除封装后短，未填造缺失字节。另有 2 组传输未完整结束。保留了 132 处源序号差异。请勿用重建文件推断原始网络丢包率。
5. 对照主表逐条回读，428,204 条记录的载荷与可用原始字段一致。重复生成的 PCAP 和 CSV 与交付文件逐字节一致。TShark 读取全部 708,897 包，IPv4 与 TCP 校验和均通过，427,932 个包显示 MMS 层，含 8 个被标为格式异常的末段包。标记报告中 104 条显示 MMS，另 1 条显示重传。此处记录数、帧数、事件数和告警数单位不同。

## Suricata 离线核对

本机 Suricata 8.0.4 含 IEC 61850 MMS 扩展和 EVE 输出，启用信息报告及结果值，关闭规则检测。仅核对解析结果，不能据此推算现场告警率。示例命令使用本机配置路径。

```sh
mkdir -p mms-logs
suricata -c /usr/local/etc/suricata/suricata.yaml -r rawdata/pcap/mms-reconstructed.pcap -l "$PWD/mms-logs" --runmode single --disable-detection --set app-layer.protocols.iec61850-mms.log-information-report=yes --set app-layer.protocols.iec61850-mms.log-information-report-values=yes --set stream.checksum-validation=yes
```

本次全量核验中，Suricata 读入 708,897 个包，输出 427,765 条 MMS 事件，其中 282,329 条为信息报告。按报告标识、报告序号、报告内部时间字段和 IEDEXPLORER 来源共匹配到 104 条不同的标记报告，对应全部 105 条源记录。第 269695、269700 包对应同一条报告。事件条数不能当作独立操作或检测告警次数。

PCAP 的 SHA-256 为 `25789b1ab2aee8e85dfb0ea75028afbc892033a3e2b0c283c07df0aefe6bd754`。完整验证包内附 SHA256SUMS。
