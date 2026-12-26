package server

import (
	"context"
	"log"
	"sync"
	"time"
)

// 各标签页共用最近一次心跳。前台每 15 秒续期，后台计时器降至每分钟一次时仍有余量。
const grace = 105 * time.Second

type activity struct {
	mu                    sync.Mutex
	timer                 *time.Timer
	stop                  context.CancelFunc
	active                int
	running, keep, locked bool
}

func newActivity(stop context.CancelFunc, locked bool) *activity {
	a := &activity{stop: stop, locked: locked, keep: locked}
	a.heartbeat()
	return a
}

// 仅在空闲且允许退出时保留一次性计时器。旧回调即使已经排队，也不能中断新任务。
func (a *activity) scheduleLocked() {
	if a.timer != nil {
		a.timer.Stop()
		a.timer = nil
	}
	if a.keep || a.active != 0 || a.stop == nil {
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(grace, func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.timer == timer {
			log.Print("工作台已空闲，退出服务")
			a.closeLocked()
		}
	})
	a.timer = timer
}

func (a *activity) heartbeat() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.scheduleLocked()
}

func (a *activity) setKeep(keep bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.locked && !keep {
		return false
	}
	a.keep = keep
	a.scheduleLocked()
	return true
}

// 同时只接受一次分析；查询可并行，直到请求结束才重新计算空闲时间。
func (a *activity) begin(analyze bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stop == nil || (analyze && a.running) {
		return false
	}
	a.active++
	if analyze {
		a.running = true
	}
	a.scheduleLocked()
	return true
}

func (a *activity) end(analyze bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.active--
	if analyze {
		a.running = false
	}
	a.scheduleLocked()
}

func (a *activity) closeLocked() {
	if a.stop != nil {
		a.stop()
		a.stop = nil
		a.scheduleLocked()
	}
}

func (a *activity) quit(force bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !force && a.active != 0 {
		return false
	}
	a.closeLocked()
	return true
}
