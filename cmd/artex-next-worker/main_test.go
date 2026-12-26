package main

import "testing"

// 审计第三批 41：ARTEX_WORKER_CAPACITY 真生效，无效回 2。
func TestWorkerCapacity(t *testing.T) {
	if workerCapacity("") != 2 || workerCapacity("5") != 5 {
		t.Fatal("capacity 解析不对")
	}
	if workerCapacity("abc") != 2 || workerCapacity("0") != 2 || workerCapacity("-1") != 2 {
		t.Fatal("无效 capacity 应回 2")
	}
	if workerCapacity("999") != 64 {
		t.Fatal("过大 capacity 应截断 64")
	}
}
