// 漏洞详情页的入口链接与返回目标。
//
// 任务内的「发现 / 复测」进入详情时带 context_task（后端据此校验继承漏洞的
// 可见性）和 context_tab（记录来源 tab）。详情页的返回按钮按这两个参数回到
// 任务详情对应的 tab，而不是一律跳回全局发现列表。全局发现列表进入时不带
// 上下文，返回全局列表。
export type FindingContextTab = "findings" | "retests";

export interface FindingBackTarget {
  href: string;
  label: string;
}

export function findingDetailHref(
  findingId: string,
  contextTaskId?: string,
  contextTab?: FindingContextTab,
): string {
  const params = new URLSearchParams({ id: findingId });
  if (contextTaskId) {
    params.set("context_task", contextTaskId);
    params.set("context_tab", contextTab ?? "findings");
  }
  return `/function/findings/detail?${params.toString()}`;
}

export function findingBackTarget(contextTaskId?: string, contextTab?: string): FindingBackTarget {
  if (!contextTaskId) {
    return { href: "/function/findings", label: "返回发现列表" };
  }
  const tab: FindingContextTab = contextTab === "retests" ? "retests" : "findings";
  const params = new URLSearchParams({ id: contextTaskId, tab });
  return {
    href: `/function/tasks/detail?${params.toString()}`,
    label: tab === "retests" ? "返回任务复测" : "返回任务发现",
  };
}
