import { useRef, useState, type ReactNode } from "react"
import { Check, Copy, X } from "lucide-react"
import { absolute } from "./model"

export function Notice({ children, dismiss }: { children:ReactNode; dismiss?:()=>void }) {
  return <div className="notice row" role="alert"><span>{children}</span>
    {dismiss && <button className="icon" type="button" onClick={dismiss} aria-label="关闭"><X/></button>}</div>
}

export function Times({ time, en }: {time:number; en:boolean}) {
  return <span className="times"><span>{absolute(time,true)} UTC</span>
    <span>{absolute(time)} {en?"Local":"本地"}</span></span>
}

export function CopyLine({text,en=false}: {text:string; en?:boolean}) {
  const [state, setState] = useState("")
  const field = useRef<HTMLElement>(null)
  async function copy() {
    try {
      await navigator.clipboard.writeText(text)
      setState("ok")
    } catch {
      const selection = window.getSelection()
      selection?.selectAllChildren(field.current!)
      setState(document.execCommand("copy") ? "ok" : "manual")
    }
    setTimeout(()=>setState(""),2400)
  }
  return <div className="copy">
    <code ref={field}>{text}</code>
    <button type="button" onClick={copy} aria-live="polite">
      {state==="ok"?<><Check/>{en?"Copied":"已复制"}</>:state==="manual"?"Ctrl+C":<><Copy/>{en?"Copy":"复制"}</>}
    </button>
  </div>
}
