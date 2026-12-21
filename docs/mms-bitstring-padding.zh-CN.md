# TShark 的 MMS 位串填充警告

在 [rawdata/pcap/mms-reconstructed.pcap](../rawdata/pcap/mms-reconstructed.pcap) 中，TShark 报告的 `Bits set in padded area: 0x3f` 可追溯到源 CSV。该警告本身不足以判断有攻击。为了复核原始导出内容，请保留重建时未修改 MMS 字节的版本。

## 从第 12 包查到源记录

在 `mms-map.csv` 中，第 12 包对应源数据第 5 条，MMS 数据从帧偏移 80 开始。源记录 `raw_mms_hex` 转为字节后，偏移 110 到 113 的 4 字节为 `84 02 06 FF`。PCAP 帧从偏移 190 开始的 4 字节完全相同。两种偏移均从 0 起算。

在这个 MMS Data 字段中，`84` 表示位串，`02` 表示内容有两个字节，`06` 表示最后一个字节的低 6 位未使用。依据 [ITU-T X.690 第 8.6.2 节](https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.690-202102-I%21%21PDF-E&lang=e&type=items)，有效位从高位开始。TShark 3.6.2 在填充区域发现 `FF & 3F = 3F`。将 `FF` 改为 `C0` 会清零填充区域，有效值仍为二进制 `11`，与本行解码后的 access_result 一致。

## 全量核对

- 67,352 个包出现值为 `0x3f` 的警告，全部来自 10.0.19.36 的 `F60_0202Master/LLN0$RP$URCB_MEAS_RTU` 报告。对应源记录同一位串均为 `84 02 06 FF`。
- 这些记录在归一化数据的 tag 列均为 normal。另一份监督表中有 16 条标为 attack，均紧随一条主表攻击记录。不能仅凭相邻关系判定具体原因，见 `mms-padding-label-disagreement.csv`。
- 汇总所有填充值，原版有 213,442 个包触发 `ber.error.bits_set_padded`。主表 105 条攻击标记记录均未触发此警告。这个字段不适合作为未授权控制的检测条件。

## 查看与复现

从项目根目录运行以下命令。第一条显示原始第 12 包，第二条使用 `rawdata/pcap/` 下的抓包与映射表生成新的查看副本和修改记录。输出路径已存在时不覆盖。第三条仅统计表示层上下文 3 映射至 MMS 后的填充警告。

```sh
tshark -n -r rawdata/pcap/mms-reconstructed.pcap -o 'uat:pres_context_list:"3","1.0.9506.2.1"' -c 12 -Y 'frame.number == 12' -V
python src/utils/normalize_mms_padding.py --output rawdata/pcap/copy.pcap --audit rawdata/pcap/changes.csv
tshark -n -r rawdata/pcap/copy.pcap -o 'uat:pres_context_list:"3","1.0.9506.2.1"' -Y ber.error.bits_set_padded -T fields -e frame.number | wc -l
```

`mms-tshark.pcap` 是便于查看的衍生文件。程序只处理可定位到完整 MMS 信息报告的位串，遇到不透明字节串时不解释其内容。逐包比对确认，修改范围为 410,219 个含非零填充位的字节及相关 TCP 校验和，覆盖 213,480 个包。数量比原版触发警告的包多 38，因为 TShark 将其中 38 个包视为重传，没有再次解析 MMS。所有帧号、时间、长度、有效位和主表 105 条攻击标记记录均保持原样。未尝试修补末段不完整的传输。

`mms-padding-changes.csv` 中的 frame_offset 是从以太网帧起点算起的字节偏移，before 和 after 是十六进制单字节值。审计表不重复列出随内容变动自动重算的校验和。
