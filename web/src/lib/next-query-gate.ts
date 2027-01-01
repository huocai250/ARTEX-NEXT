/**
 * 只允许最新一次查询提交状态。轮询重叠、筛选条件切换或组件卸载时，
 * 通过 invalidate 使旧请求的回调失效，避免慢响应覆盖新结果。
 */
export interface LatestRequestGate {
  begin(): () => boolean;
  invalidate(): void;
}

export function createLatestRequestGate(): LatestRequestGate {
  let generation = 0;
  return {
    begin() {
      const token = ++generation;
      return () => token === generation;
    },
    invalidate() {
      generation += 1;
    },
  };
}
