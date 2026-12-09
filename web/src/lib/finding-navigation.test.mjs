// finding-navigation 纯函数测试（issue #115）：任务内发现/复测进入漏洞详情后，
// 返回按钮必须回到任务对应 tab，而不是全局发现列表。
import { strict as assert } from "node:assert";
import test from "node:test";

import { findingBackTarget, findingDetailHref } from "./finding-navigation.ts";

test("全局发现列表入口不带任务上下文", () => {
  assert.equal(findingDetailHref("42"), "/function/findings/detail?id=42");
});

test("任务发现入口携带 context_task 与来源 tab", () => {
  assert.equal(
    findingDetailHref("42", "7", "findings"),
    "/function/findings/detail?id=42&context_task=7&context_tab=findings",
  );
});

test("任务复测入口携带 context_task 与来源 tab", () => {
  assert.equal(
    findingDetailHref("42", "7", "retests"),
    "/function/findings/detail?id=42&context_task=7&context_tab=retests",
  );
});

test("返回目标：任务发现", () => {
  assert.deepEqual(findingBackTarget("7", "findings"), {
    href: "/function/tasks/detail?id=7&tab=findings",
    label: "返回任务发现",
  });
});

test("返回目标：任务复测", () => {
  assert.deepEqual(findingBackTarget("7", "retests"), {
    href: "/function/tasks/detail?id=7&tab=retests",
    label: "返回任务复测",
  });
});

test("返回目标：未知来源 tab 回退到任务发现", () => {
  assert.deepEqual(findingBackTarget("7", "unknown"), {
    href: "/function/tasks/detail?id=7&tab=findings",
    label: "返回任务发现",
  });
});

test("返回目标：无任务上下文时回全局发现列表", () => {
  assert.deepEqual(findingBackTarget("", "retests"), {
    href: "/function/findings",
    label: "返回发现列表",
  });
  assert.deepEqual(findingBackTarget(undefined, undefined), {
    href: "/function/findings",
    label: "返回发现列表",
  });
});
