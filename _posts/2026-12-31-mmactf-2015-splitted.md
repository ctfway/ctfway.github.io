---
layout:     post
title:      "把拆散的 zip 拼回来，再去 PSD 的透明度里找字"
subtitle:   "MMACTF 2015 splitted：HTTP 206 分片重组与 PSD 通道解析"
date:       2026-12-31 21:18:00 +0800
author:     "CTF之路"
header-img: "img/post-bg-2015.jpg"
catalog: true
tags:
    - Misc
    - CTF
---

一道老流量题，附件里除了 `splitted.pcap`，还躺着 `1.json`、`exp.py`、`flag.zip`、`flag.psd`。后四个是前人留下的解题痕迹，正好拿来对照验证，但真正要搞清楚的是：这堆分片怎么拼、flag 又藏在哪一层。

## 流量里是 8 段 HTTP 206

过滤 `http.response.code == 206`，一共 8 个响应，头里都有这么一行：

```http
Content-Range: bytes 2345-2813/3745
Content-Length: 469
Content-Type: application/zip
```

8 段长度都是 469 字节，最后一段 462 字节，起始偏移分别是 0、469、938、1407、1876、2345、2814、3283，刚好无缝拼满 `3745` 字节的 zip。服务端把同一个文件按 Range 切开发给了客户端，抓包里每段的顺序是乱的，所以必须按 `Content-Range` 的起始偏移排序，不能按包序直接拼。

`1.json` 是用 Wireshark 导出的 JSON，每段的十六进制 body 在 `media.type` 字段里。核心逻辑就十几行：

```python
parts = {}
for item in data:
    layers = item["_source"]["layers"]
    for line in layers.get("http.response.line", []):
        m = re.search(r"Content-Range: bytes (\d+)-(\d+)/(\d+)", line)
        if m and layers.get("media.type"):
            start, end, _ = map(int, m.groups())
            raw = bytes.fromhex(layers["media.type"][0])
            assert len(raw) == end - start + 1
            parts[start] = raw

zip_bytes = b"".join(parts[k] for k in sorted(parts))
```

拼出来正好 3745 字节，解压只有一个 `flag.psd`。

## PSD 的三个 RGB 通道全是纯色

用 `file` 看是标准 Photoshop 文档：`8BPS` 版本 1，640×400，8 位 RGB。想直接看图又没装图像工具，就自己按 PSD 格式拆：

- 26 字节文件头之后，依次是颜色模式数据段、图像资源段、图层与蒙版信息段，最后才是合成图像数据。
- 图层与蒙版信息段里记录图层数，每个图层记录包含边界矩形、通道列表（通道 ID + 数据长度）、混合模式、扩展数据（图层名等）。
- 图层记录之后紧跟着每个图层各通道的像素数据。

这个文件有 2 个图层，名字分别是「レイヤー」和「背景」。解开 RGB 一看：上层全黑，下层全白，纯色到连一个非背景像素都没有。flag 不可能在这儿。

真正有内容的是图层 0 的 **alpha 通道（通道 ID = -1）**，它的压缩后长度是 10567 字节，比其它通道的 4802 字节大出一截。

## 通道数据的 RLE 细节

PSD 的 RLE 通道不是一整块压缩流，格式分三层：

1. 开头 2 字节是压缩标志，这里是 `1`（RLE）。
2. 接着是每行 2 字节的无符号长度表，图像高 400，所以共 800 字节，每项记录对应行压缩后占多少字节。
3. 之后是各行的 RLE 数据。每行解码时，控制字节是**有符号 int8**（这点最容易踩坑，按 int16 读会全盘错乱）：
   - `n >= 0`：后面紧跟 `n + 1` 个字面量字节；
   - `-128 < n < 0`：后面 1 个字节重复 `-n + 1` 次；
   - `n == -128`：空操作。

最容易疑惑的是「每行长度表之和 + 802 恰好等于通道记录里的长度」——比如 RGB 通道 `2 + 800 + 4000 = 4802`，alpha 通道 `2 + 800 + 9765 = 10567`，对得上就说明偏移没读错。

解码后可以按行输出 ASCII 预览：只有第 170～210 行有非零像素，其余全是透明。把这些像素按 2 倍降采样打印成字符画，文字轮廓就出来了，逐字符还原得到：

`flag{sneak_spy_sisters}`

## 小结

这题两层隐藏：流量层用 HTTP 206 把一个 zip 打散成 8 片，得按 `Content-Range` 重组；文件层把文字塞进 PSD 的 alpha 通道，RGB 反而是纯黑纯白的障眼法。全程不需要任何第三方库，标准库 `struct` + `zlib` + `re` 就能走通，完整脚本见题目目录的 `solve.py`。
