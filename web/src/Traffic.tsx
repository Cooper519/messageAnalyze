import { useState, type PointerEvent } from "react"
import { RotateCcw } from "lucide-react"
import { bytes, fmt, second, type Report, type Scope } from "./model"

// 图表放大至与选区重叠的完整桶；事件查询仍使用精确边界，不插值拆分两端的流量。
export function Traffic({report:r,scope,change}:{report:Report; scope?:Scope; change:(s?:Scope)=>void}) {
  const en = r.lang==="en"
  const duration = r.end-r.start
  const all = r.traffic || []
  const step = duration / (all.length || 1)
  const first = scope && step>0 ? Math.max(0,all.filter(p=>p.time<=scope.from).length-1) : 0
  const stop = scope ? all.findIndex(p=>p.time>=scope.to) : -1
  const last = stop<0 ? all.length : Math.max(first+1,stop)
  const points = all.slice(first,last)
  const start = points[0]?.time ?? r.start
  const end = all[last]?.time ?? r.end
  const span = end-start
  const peak = Math.max(0,...points.map(p=>p.bytes))
  const [hover,setHover] = useState<number>()
  const [drag,setDrag] = useState<number>()
  const current = hover!==undefined ? points[Math.min(points.length-1,Math.floor(hover*points.length))] : undefined
  const fraction = (e:PointerEvent) => {
    const rect = e.currentTarget.getBoundingClientRect()
    return Math.min(1,Math.max(0,(e.clientX-rect.left)/rect.width))
  }
  const selecting = drag!==undefined && hover!==undefined
  const max = Number(duration.toFixed(6))
  return <section className="traffic">
    <div className="row">
      <h2>{en?"Traffic":"流量分布"} {scope && <span className="muted">({points.length}/{all.length} {en?"bins":"桶"})</span>}</h2>
      <small>{current ? <>{second(current.time-r.start)} · {bytes(current.bytes)} · {fmt(current.packets)} {en?"packets":"包"}</> :
        !!points.length && <>{en?"Peak":"峰值"} {bytes(peak)} · {second(step)} {en?"/ bin":"/ 桶"}</>}</small>
    </div>
    <div className="graph" role="img" aria-label={en?"Bytes per interval":"区间字节数"}
      onPointerDown={e=>{
        if (e.button!==0 || span<=0) return
        e.currentTarget.setPointerCapture(e.pointerId)
        setHover(fraction(e)); setDrag(fraction(e))
      }}
      onPointerMove={e=>setHover(fraction(e))}
      onPointerLeave={()=>setHover(undefined)}
      onPointerUp={e=>{
        if (drag===undefined) return
        const position = fraction(e)
        if (Math.abs(position-drag)>.005) change({from:start+Math.min(drag,position)*span,to:start+Math.max(drag,position)*span})
        setDrag(undefined);setHover(undefined)
      }}
      onPointerCancel={()=>{setDrag(undefined);setHover(undefined)}}>
      <svg viewBox="0 0 1200 100" preserveAspectRatio="none" aria-hidden>
        {[0,50,100].map(y=><line key={y} x1="0" x2="1200" y1={y} y2={y} stroke="var(--line)" strokeDasharray="4 4"/>)}
        {points.map((p,i)=>{
          const height = p.bytes ? Math.max(1,100*p.bytes/peak) : 0
          const width = 1200/points.length
          return <rect key={i} x={width*i+width*.07} y={100-height} width={width*.86} height={height}
            fill={current===p?"var(--ink)":"var(--signal)"}/>
        })}
        {scope && span>0 && <>
          <rect x="0" y="0" width={(scope.from-start)/span*1200} height="100" fill="white" fillOpacity=".65"/>
          <rect x={(scope.to-start)/span*1200} y="0" width={(end-scope.to)/span*1200} height="100" fill="white" fillOpacity=".65"/>
        </>}
        {selecting && <rect x={Math.min(drag,hover)*1200} y="0" width={Math.abs(drag-hover)*1200} height="100"
          fill="var(--signal)" stroke="var(--signal)" fillOpacity=".13"/>}
      </svg>
    </div>
    <div className="row labels">
      <small>{second(start-r.start)}</small>
      {duration>0 && <small>{points.length===1 ? (en?"Single bin · drag to filter events":"已到最小桶，拖选筛事件") : (en?"Drag to zoom & filter":"拖选放大并筛选事件")}</small>}
      <small>{second(end-r.start)}</small>
    </div>
    {scope && duration>0 && <div className="overview">
      <small>{en?"Full capture":"全程"}</small>
      <div><i style={{left:100*(scope.from-r.start)/duration+"%",width:100*(scope.to-scope.from)/duration+"%"}}/></div>
      <small>{second(duration)}</small>
    </div>}
    {scope && <small>{en?"Full bins shown. Events use the exact interval below.":"图表保留整桶流量，事件按下方时间窗筛选。"}</small>}
    {max>0 && <form key={scope?.from+"-"+scope?.to} className="window" onSubmit={e=>{
      e.preventDefault()
      const data = new FormData(e.currentTarget)
      const from=Number(data.get("from")), to=Number(data.get("to"))
      if(from>to) {window.alert(en?"Start must not exceed end":"起始时间不能晚于结束时间");return}
      change({from:from===max?r.end:r.start+from,to:to===max?r.end:r.start+to})
    }}>
      <label>{en?"Start":"起点"} <input required type="number" name="from" min="0" max={max} step="any"
        defaultValue={scope?Number((scope.from-r.start).toFixed(6)):0}/> s</label>
      <label>{en?"End":"终点"} <input required type="number" name="to" min="0" max={max} step="any"
        defaultValue={scope?Number((scope.to-r.start).toFixed(6)):max}/> s</label>
      <button>{en?"Apply":"应用时间窗"}</button>
      {scope && <button className="bare" type="button" onClick={()=>change()}><RotateCcw/>{en?"Reset":"全程"}</button>}
    </form>}
  </section>
}
