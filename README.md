# CTF之路

CTF 学习笔记与 writeup 博客：<https://ctfway.github.io>

记录 CTF 刷题过程中的思路与题解，目前主要方向为逆向（Reverse）、杂项（Misc），也在学习 Web 与 Pwn。

## 技术栈

- [Jekyll](https://jekyllrb.com/) 静态站点生成
- 主题基于 [Hux Blog](https://github.com/Huxpro/huxpro.github.io)（Apache-2.0）
- [GitHub Actions](.github/workflows/jekyll.yml) 自动构建并部署到 GitHub Pages

## 本地预览

需要 Ruby 与 Bundler：

```sh
bundle install
bundle exec jekyll serve
```

浏览器打开 <http://localhost:4000>。

## 写文章

在 `_posts/` 下新建 `YYYY-MM-DD-english-slug.md`（日期 + 英文短横线 slug，中文标题写在 `title` 字段）：

```yaml
---
layout: post
title: "文章标题"
subtitle: "副标题"
date: 2026-01-01 10:00:00
author: "CTF之路"
header-img: "img/post-bg-2015.jpg"
catalog: true
tags:
    - Reverse
---
```

## 目录结构

- `_posts/`：文章
- `_layouts/`、`_includes/`：主题模板
- `img/`、`css/`、`js/`：静态资源
- `_config.yml`：站点配置

## 许可

主题与代码基于 [Hux Blog](https://github.com/Huxpro/huxpro.github.io)，遵循 Apache License 2.0，版权声明见 [LICENSE](LICENSE)。
