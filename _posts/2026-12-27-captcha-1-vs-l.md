---
layout:     post
title:      "认不清 1 和 l 的时候，别用眼睛"
subtitle:   "一次 20 关验证码的解题记录"
date:       2026-12-27 17:01:00 +0800
author:     "CTF之路"
header-img: "img/post-bg-2015.jpg"
catalog: true
tags:
    - Web
    - CTF
---

第一页做得很像正经产品：介绍、卖点、加入候补名单，连配图都挑了张 AI 照片。导航栏里有个 Flag，点进去才明白这题要干嘛——先过 20 关验证码，才给 flag。

![首页](/img/web-writeup/01-home.png)

Flag 页只有一句话和一只勾选框，写着「I'm totally not a robot」。点了之后弹出真正的挑战：上面一张示例字形，下面 9 张图，要求把所有和示例同类的字符都选上。

![Flag 入口](/img/web-writeup/02-flag-entry.png)

![验证码挑战](/img/web-writeup/04-captcha.png)

麻烦在于字符只有 `1` 和 `l`，字体是 Times New Roman，背景色和绘制位置每张都随机。人眼盯久了也容易看岔，偏偏后面还有时间限制。我没打算靠眼神硬扛，先去翻了页面底下那行「Check out our API documentation!」。

![API 文档](/img/web-writeup/03-api-docs.png)

文档把整个接口摊开了：`POST /api/challenge` 不带 token 时发一张新挑战，返回 `challenge`（token）、`expected`（示例图）、`images`（9 张 PNG）和 `time`（剩余秒数）；带着 `X-Captcha-Challenge` 头和 `{"answer": [9 个布尔值]}` 再 POST，就算作答。答对给下一关的 token，全过完返回 `flag`。

真正好用的点有两个。一个是根本不用分清示例是 `1` 还是 `l`：取每张图角落像素当背景色，按 RGB 距离估算字形覆盖率，裁出包围盒再缩放到 20×48，然后算 9 张图与示例的平均像素差。同类的差基本在 0 到 1 之间，异类在 30 以上，中间一刀切就能分开，9 个距离的中点直接当阈值，连常数都不用调。另一个是答错不消费 token，把 9 个布尔值整体取反、用同一个 token 重发就行，所以第一次不知道「和示例同类」该填 `true` 还是 `false` 也不影响。

后面的 2 到 20 关，机制跟第一关完全一样，每关重新发一个 token、一张新的示例图和 9 张新图，答对才换下一关。变的是时限：第一关 120 秒，第二关 30 秒，第三、四关 10 秒，之后逐关往下掉到 2 秒，从第十二关起一直到第二十关都是 2 秒。到这个速度，手工点 9 个格子再提交基本没戏，同一套分类加提交的循环跑二十遍就过了；中途哪关答错或者超时，就点「Start over」从头再来。

最后接口给的是：

```text
flag{synthetic_cdo_returns_111l1l1l1l1l1l111l1ll11l1lll1l1l1l1l}
```

这题没考什么高深东西，卡人的地方就是「别跟肉眼较劲」。把颜色先归一化掉，`1` 和 `l` 的差别其实一直在像素里摆着。
