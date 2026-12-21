# IEC 61850 MMS 重建抓包

本目录保存从 [428,204 条 MMS 导出记录](../../data/raw/mms_capture_normalized.csv.gz)重建的抓包及配套文件，供 Wireshark、TShark 和 Suricata 离线分析。想快速查看报文，可以直接用浏览器打开 [preview.html](preview.html)。

Git LFS 管理 `mms-reconstructed.pcap` 和 `mms-map.csv`。如果克隆后这两个文件只含几行指针文本，可在仓库根目录运行 `git lfs pull`，也可从 [mms-full.zip](mms-full.zip) 解压这两个文件。

**抓包保留了源记录中的 MMS 字节。** 缺失的协议封装、TCP 握手和部分确认包由重建程序补齐。请勿用这个文件推算现场的丢包率、包速率或往返时延。

## 文件说明

| 文件 | 用途 |
| --- | --- |
| [mms-reconstructed.pcap](mms-reconstructed.pcap) | 全量抓包，共 708,897 个包。保留源数据中的位串填充位，可直接用 Wireshark 打开。 |
| [mms-map.csv](mms-map.csv) | 完整对照表。按 PCAP 包号查源记录、时间、连接、标签、帧内字节位置及重建备注，也可反向查找。 |
| [attack-map.csv](attack-map.csv) | 从完整对照表中筛出的 105 条 `tag=attack` 报告，便于定位可疑操作。这些标签来自数据集，不代表检测引擎已告警。 |
| [preview.html](preview.html) | 离线交互预览。可查看前 24 个包、一组控制操作和全部攻击标记报告，点击包号可查看帧字节。 |
| [mms-full.zip](mms-full.zip) | 重建验证包。内含抓包、对照表、预览页、重建脚本、Wireshark 配置、异常清单、Suricata 报告匹配结果和校验值。两份填充位分析表在压缩包外。 |
| [reconstruct_pcap.py](reconstruct_pcap.py) | [仓库重建脚本](../../src/utils/reconstruct_pcap.py)的副本。可在本仓库中重新生成 PCAP 和完整对照表。 |
| [mms-padding-changes.csv](mms-padding-changes.csv) | 填充位清零实验的修改明细，记录包号、源记录号、帧内偏移、未使用位数和修改前后的字节。当前 PCAP 保留 `before` 列中的原值。 |
| [mms-padding-label-disagreement.csv](mms-padding-label-disagreement.csv) | 出现 `0x3f` 填充警告且主表与监督表标签不同的 16 条记录。表中 `frame` 对应 PCAP 包号，`record` 对应源记录号。 |

## 从攻击标记定位报文

例如，`attack-map.csv` 中的源记录 **921** 对应 PCAP 第 **1511** 包。用 Wireshark 打开抓包后，输入显示过滤器 `frame.number == 1511`。

若协议只显示到 PRES，可将表示层上下文 `3` 映射到 MMS 的 `1.0.9506.2.1`。也可以在本目录运行以下命令，临时指定映射并查看该包。

```sh
tshark -n -r mms-reconstructed.pcap -c 1511 \
  -o 'uat:pres_context_list:"3","1.0.9506.2.1"' \
  -Y 'frame.number == 1511 && mms' -V
```

读取 `mms-map.csv` 时，注意以下区别。

- **编号**　`packet` 是 Wireshark 包号，`source_record` 是源数据去掉表头后从 1 开始的记录号，`frame_number` 是导出时的帧号。一个包可能对应多条源记录。用 `raw_offset` 和 `raw_length` 定位每条记录的字节，偏移从帧首的 0 开始。
- **包类型**　`kind=reconstructed` 表示源记录对应的数据包。其余 `synthetic_*` 包包括 21 个模拟握手包和 280,711 个模拟数据确认包，源记录号和标签为空。
- **时间与标签**　无时区的采集时间按 UTC+8 解释。`tag` 来自归一化数据，`supervised_final_tag` 来自[监督标签表](../../data/labels/mms_full_capture_supervised_labels.csv)。两列独立保留。

## 重新生成

在本目录使用 Python 3.11 或更高版本运行。需要本地 Git 历史中的 `bcc71fb` 提交来补回 TCP 序号、确认号和长度。示例将结果写入新目录，避免覆盖已有抓包。

```sh
python reconstruct_pcap.py ./rebuild
```

脚本只生成 `rebuild/mms-reconstructed.pcap` 和 `rebuild/mms-map.csv`。验证方法、已知缺失及 TShark 警告详见[重建与解析说明](../../docs/mms-reconstruction.zh-CN.md)和[位串填充警告分析](../../docs/mms-bitstring-padding.zh-CN.md)。
