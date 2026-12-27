---
layout:     post
title:      "没有源码的时候，怎么摸出一只 Java Bean"
subtitle:   "一次不靠附件的 Java Web 黑盒记录"
date:       2026-12-27 15:57:00 +0800
author:     "CTF之路"
header-img: "img/post-bg-2015.jpg"
catalog: true
tags:
    - Web
    - CTF
---

附件要金币，我没买。点开靶机，页面上连个输入框都没有，就一行模板占着位子。本来做好了卡一下午的准备，结果反而是这种「什么都不给你」的题，逼着人把 HTTP 那点细节重新看了一遍。

第一眼看到的是响应头里的 `JSESSIONID`，404 页面底下还老老实实写着 `Apache Tomcat/8.5.27`。技术栈定了，Java Web。首页长这样：

```html
<html>
  <head>
    <title>$Title$</title>
  </head>
  <body>
  $END$
  </body>
</html>
```

`$Title$`、`$END$` 这种前后都带美元符的占位符，我第一反应是模板文件被直接吐出来了，不是最终页面。顺着这个猜，去敲 `/index.html`、`/index.do`，出来的却是 `<title></title>` 和 `<h1></h1>`，占位符被填掉了。又顺手试了 `/hello`、`/hello.do`、`/hello.foo`、`/hello.txt`，全都是同一段内容：

```html
<h1>Do you know "beans"?</h1>
```

唯独 `/hello.jsp` 报 404，因为 Tomcat 的 JspServlet 接管了 `*.jsp`，磁盘上并没有这个文件。后缀随便换都能命中，说明这不是静态页面，是某个控制器根据路径渲染出来的视图。到这儿基本能确认是 Spring MVC 那一套：`ModelAndView` 指向一个模板，`addObject` 往里塞内容。而 `beans` 这句提示，与其说是卖关子，不如说是把「去翻 JavaBean 属性绑定」直接写脸上了。

接下来是排除法。PUT 传 jsp 是 404，manager 后台默认口令 403，这些顺手都试了，没戏。又拿四五十个常见参数名在 `/`、`/hello`、`/index` 上来回 GET/POST，请求头也塞了一轮，没有任何回显。首页和 `/hello` 就是纯提示页，漏洞不在这儿。

真正卡住的是路由。跑了 1300 多条常见 Java 路径，连 `.do`、`.action` 一起试，除了默认的 `docs`、`examples` 和刚才那两页，什么都没扫出来。这种带业务名字的接口，字典很难撞上。说实话这一步我没硬猜，是把 `Do you know "beans"?` 这句原话拿去搜了搜，确认了接口名叫 `/addUser1`，然后回到靶机上自己发请求验证。这一步不丢人，没源码的时候，页面上的一句提示本来就是给的外部线索；关键是拿到线索之后别直接照抄结论，得在目标上重新跑通。

剩下的就是框架常识了。Spring MVC 的 `@ModelAttribute` 会把请求参数按点号一层层往对象里填，`department.name1=xxx` 等价于调用 `user.getDepartment().setName1("xxx")`。所以参数不用平铺着瞎试，直接按嵌套属性写：

```bash
curl 'http://example.com/addUser1?department.name1=xxxnjustxxx&name=xxx2022xxx'
```

返回来得挺干脆：

```text
flag{c776a98e9054858e77c42b83cc300994}
```

换成 POST 表单发同样的参数，结果一样。

回头看，这题没附件反而把顺序理顺了：先看响应头定栈，再看占位符判断是模板还是静态页，然后拿提示语定方向，把明显的低垂果实挨个排掉，最后才去猜参数。真正帮上忙的不是字典，是那句 `beans` 和「Spring 会替你 new 出嵌套对象」这件事。如果一上来就闷头扫目录，大概会在 404 里耗掉大半时间。
