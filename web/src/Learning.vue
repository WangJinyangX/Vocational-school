<script setup lang="ts">
import {useAction} from './useAction'
import {computed,onMounted,onBeforeUnmount,reactive,ref} from 'vue'
import {api,ApiError,yuan,readable,type Account,type Course,type Lesson,type Category,type Order,type TextHit} from './api'
const props=defineProps<{page:string;user:Account|null}>(),emit=defineEmits<{navigate:[string]}>()
const categories=ref<Category[]>([]),courses=ref<Course[]>([]),library=ref<{course:string;title:string;durationMinutes:number;observedSeconds:number;canStudy:boolean;originalState:string|null;availabilityReason:string|null;expiresAt:string|null}[]>([]),orders=ref<Order[]>([]),supplements=ref<{kind:string;body:string}[]>([])
const chosen=ref<Course|null>(null),outline=ref<Lesson[]>([]),lesson=ref<Lesson|null>(null),text=ref(''),note=ref(''),revision=ref(-1),observed=ref(0),resume=ref(0)
const pageIndex=ref(0),pageSize=12;const filters=reactive({q:'',category:'',difficulty:'',preview:false,maxMinutes:0}),video=ref<HTMLVideoElement|null>(null),mediaError=ref(false)
const coupon=ref('');let timer:number|undefined
const textQuery=ref(''),textHits=ref<TextHit[]>([]),searchedText=ref(false)
const {busy,error,message,run}=useAction()
async function search(reset=true){if(reset)pageIndex.value=0;courses.value=[];const q=new URLSearchParams({q:filters.q,page:String(pageIndex.value),size:String(pageSize)});if(filters.category)q.set('category',filters.category);if(filters.difficulty)q.set('difficulty',filters.difficulty);if(filters.preview)q.set('preview','true');if(filters.maxMinutes>0)q.set('maxMinutes',String(filters.maxMinutes));courses.value=await api('/catalog?'+q)}
async function searchText(){await run(async()=>{textHits.value=[];searchedText.value=false;const q=textQuery.value.trim();if(!q)return;textHits.value=await api<TextHit[]>('/study/search?'+new URLSearchParams({q}));searchedText.value=true})}
async function openTextReference(hit:TextHit){await run(async()=>{
  stop()
  chosen.value=null
  lesson.value=null
  textHits.value=[]
  searchedText.value=false
  const url='/study/'+hit.courseId+'/'+hit.lessonId
  try{
    const course=await api<Course>('/catalog/'+hit.courseId)
    const lessons=await api<Lesson[]>('/catalog/'+hit.courseId+'/outline')
    const target=lessons.find(l=>l.id===hit.lessonId&&l.kind==='TEXT')
    if(course.revision!==hit.revision||!target)throw new ApiError(409,'学习资料版本已更新')
    const teaching=await api<{kind:string;body:string}[]>('/study/'+hit.courseId+'/supplements')
    const n=await api<{body:string;revision:number}>(url+'/note')
    const p=await api<{resumeSecond:number;observedSeconds:number}>(url+'/progress')
    const data=await api<Lesson>(url+'/reference?'+new URLSearchParams({revision:String(hit.revision)}))
    outline.value=lessons
    supplements.value=teaching
    note.value=n.body;revision.value=n.revision
    resume.value=p.resumeSecond;observed.value=p.observedSeconds
    mediaError.value=true
    text.value=data.text??''
    chosen.value=course
    lesson.value=target
  }catch(e){
    if(e instanceof ApiError&&[403,404,409].includes(e.status))throw new Error('课程权益或发布版本已变化，请重新搜索。')
    throw e
  }
})}
async function movePage(delta:number){await run(async()=>{pageIndex.value=Math.max(0,pageIndex.value+delta);await search(false)})}
async function load(){if(props.page==='catalog'){categories.value=await api('/catalog/categories');await search()}if(props.page==='library')library.value=await api('/study');if(props.page==='orders')orders.value=await api(props.user?.role==='ADMIN'?'/admin/orders':'/orders')}
const availabilityLabels:Record<string,string>={NO_CURRICULUM:'原课程缺少目录或学习资料',NO_INSTRUCTOR_OR_CURRICULUM:'原课程缺少有效教师与资料',ASSESSMENT_PAPER_MISSING:'原课程缺少试卷',HISTORICAL_ASSESSMENT_ONLY:'仅保留原考试历史',ORIGINAL_DRAFT:'原课程仍是草稿',ORIGINAL_RETIRED:'原课程已退休',NO_ACTIVE_INSTRUCTOR:'原课程尚无有效教师',MISSING_VERIFIED_CONTENT:'原学习资料未能验证'}
const studying=computed(()=>props.page==='library')
function stop(){if(timer!==undefined)window.clearInterval(timer);timer=undefined}
async function details(id:string){
  await run(async()=>{
    stop()
    lesson.value=null
    coupon.value=''
    const course=await api<Course>('/catalog/'+id)
    outline.value=await api<Lesson[]>('/catalog/'+id+'/outline')
    supplements.value=await api((studying.value?'/study/':'/catalog/')+id+'/supplements')
    chosen.value=course
  })
}
function lessonPath(id:string){
  return studying.value?'/study/'+chosen.value!.id+'/'+id:'/catalog/'+chosen.value!.id+'/preview/'+id
}
const path=computed(()=>chosen.value&&lesson.value?lessonPath(lesson.value.id):'')
async function open(l:Lesson){
  await run(async()=>{
    stop()
    lesson.value=null
    mediaError.value=false
    const url=lessonPath(l.id)
    const data=await api<Lesson>(url)
    if(studying.value){
      const n=await api<{body:string;revision:number}>(url+'/note')
      const p=await api<{resumeSecond:number;observedSeconds:number}>(url+'/progress')
      note.value=n.body
      revision.value=n.revision
      resume.value=p.resumeSecond
      observed.value=p.observedSeconds
    }
    text.value=data.text??data.studyText??''
    lesson.value=l
  })
}
async function heartbeat(active:boolean){
  const player=video.value
  if(!studying.value||!path.value||!player)return
  try{
    const p=await api<{resumeSecond:number;observedSeconds:number}>(path.value+'/progress','POST',{event:crypto.randomUUID(),position:Math.floor(player.currentTime),active})
    if(video.value!==player)return
    resume.value=p.resumeSecond
    observed.value=p.observedSeconds
  }catch(e){
    if(video.value!==player)return
    stop()
    error.value=e instanceof Error?e.message:'记录失败'
  }
}
function start(){stop();if(studying.value)timer=window.setInterval(()=>void heartbeat(true),10000)}
function resumeVideo(){if(video.value&&resume.value<video.value.duration)video.value.currentTime=resume.value}
async function saveNote(){await run(async()=>{const n=await api<{revision:number}>(path.value+'/note','PUT',{body:note.value,revision:revision.value});revision.value=n.revision},'笔记已保存')}
async function purchase(){await run(async()=>{await api('/orders','POST',{course:chosen.value!.id,key:crypto.randomUUID(),coupon:coupon.value||null});emit('navigate','orders')})}
async function orderAction(o:Order,op:string){await run(async()=>{await api('/orders/'+o.id+'/'+op,'POST',{event:crypto.randomUUID()});await load()},'订单状态已更新')}
onMounted(()=>run(load));onBeforeUnmount(stop)
</script>
<template><fieldset class="workspace" :disabled="busy" :aria-busy="busy" aria-label="课程与学习"><div v-if="error" class="alert" role="alert">{{error}}</div><div v-if="message" class="success" role="status">{{message}}</div>
<template v-if="page==='orders'"><p class="muted">所有交易均为模拟，不收取真实款项。</p><div class="panel" v-for="o in orders" :key="o.id"><div class="row"><strong>{{readable(o.state)}} · ¥{{yuan(o.quotedMinor)}}</strong><small>{{o.id}}<span v-if="o.discountMinor"> · 优惠 ¥{{yuan(o.discountMinor)}}</span></small></div><p v-if="o.historical" class="muted">历史交易，仅供查看。</p><button v-if="!o.historical&&o.state==='PENDING'&&user?.role==='STUDENT'" @click="orderAction(o,'simulate-pay')">模拟支付</button><button class="quiet" v-if="!o.historical&&o.state==='PENDING'" @click="orderAction(o,'cancel')">取消</button><button class="quiet" v-if="!o.historical&&o.state==='PAID'" @click="orderAction(o,'refund')">模拟退款</button></div><p v-if="!orders.length&&!busy&&!error" class="empty">暂无交易。</p></template>
<template v-else><div v-if="page==='catalog'&&!chosen" class="filters"><input v-model="filters.q" placeholder="搜索课程关键词" aria-label="课程搜索" @keyup.enter="run(search)"><select v-model="filters.category" aria-label="课程分类"><option value="">所有分类</option><option v-for="c in categories" :key="c.id" :value="c.id">{{c.name}}</option></select><select v-model="filters.difficulty" aria-label="难度"><option value="">所有难度</option><option>FOUNDATION</option><option>INTERMEDIATE</option><option>ADVANCED</option></select><label>预计时长上限（分钟）<input type="number" min="0" v-model.number="filters.maxMinutes" aria-label="预计时长上限"></label><label class="check"><input type="checkbox" v-model="filters.preview">仅可试看</label><button @click="run(search)">查询</button></div>
<section v-if="studying&&!chosen" class="panel" aria-label="学习正文搜索"><h3>在我的学习中查证正文</h3><p class="muted">仅检索当前有学习权益的已发布文字小节；按字面关键词匹配，不生成答案。</p><div class="filters"><input v-model="textQuery" maxlength="160" aria-label="学习正文关键词" placeholder="输入正文中的关键词" @keyup.enter="searchText"><button @click="searchText" :disabled="!textQuery.trim()">搜索正文</button></div><p v-if="searchedText" role="status">{{textHits.length?'匹配 '+textHits.length+' 节（最多展示20节）':'没有匹配的可学习文字内容。'}}</p><div v-for="hit in textHits" :key="hit.courseId+':'+hit.lessonId+':'+hit.revision" class="panel inner"><h4>{{hit.courseTitle}} / {{hit.chapter?hit.chapter+' / ':''}}{{hit.ordinal}} · {{hit.lessonTitle}}</h4><p class="muted">发布版本 {{hit.revision}}</p><p class="content">{{hit.excerpt}}</p><button @click="openTextReference(hit)">查看原文</button></div></section>
<div v-if="!chosen" class="cards"><button class="card" v-for="c in page==='catalog'?courses:library" :key="'id' in c?c.id:c.course" :disabled="'course' in c&&!c.canStudy" @click="details('id' in c?c.id:c.course)"><small>职业技能</small><h2>{{c.title}}</h2><p v-if="'description' in c">{{c.description}}</p><span v-if="'minorPrice' in c">¥{{yuan(c.minorPrice)}} · {{c.durationMinutes}}分钟</span><span v-else>累计有效学习 {{c.observedSeconds}}秒 · 预计{{c.durationMinutes}}分钟 →</span><template v-if="'course' in c"><p v-if="!c.canStudy" class="muted">原有学习权益仍保留 · 原状态 {{readable(c.originalState??'')}} · {{availabilityLabels[c.availabilityReason??'']??'当前课程不可学习'}}</p><small v-if="c.expiresAt">权益有效至 {{new Date(c.expiresAt).toLocaleString()}}</small></template></button><p v-if="!busy&&!error&&(page==='catalog'?courses:library).length===0" class="empty">暂时没有课程。</p></div>
<div v-if="page==='catalog'&&!chosen" class="filters"><button :disabled="pageIndex===0" class="quiet" @click="movePage(-1)">上一页</button><span>第 {{pageIndex+1}} 页</span><button :disabled="courses.length<pageSize" @click="movePage(1)">下一页</button></div><section v-if="chosen" class="panel"><button class="quiet" @click="chosen=null;stop()">← 返回课程</button><img v-if="chosen.hasCover" :src="'/api/catalog/'+chosen.id+'/cover'" alt="课程封面" style="max-width:240px;max-height:160px;object-fit:contain"><h2>{{chosen.title}}</h2><p>{{chosen.description||'原课程未提供简介'}}</p><div v-for="s in supplements" :key="s.kind" class="panel inner"><small>{{({AUDIENCE:'适用人群',DETAIL:'课程详情',OUTCOMES:'学习目标',PREREQUISITES:'先修要求',PRACTICE:'实践概述',HANDOUT:'讲义'} as Record<string,string>)[s.kind]??s.kind}}</small><p class="content">{{s.body}}</p></div><p>教师：{{chosen.instructor}} · {{chosen.durationMinutes?chosen.durationMinutes+"分钟":"时长未提供"}} · ¥{{yuan(chosen.minorPrice)}}</p><div v-if="user?.role==='STUDENT'&&!studying" class="filters"><input v-model="coupon" placeholder="可选优惠码" aria-label="优惠码"><button :disabled="chosen.saleOpen===false" @click="purchase">创建模拟订单</button><span v-if="chosen.saleOpen===false" class="muted">原课程当前不开放销售</span></div><h3>教学大纲</h3><div v-for="l in outline" :key="l.id" class="row"><span>{{l.chapter?l.chapter+" / ":""}}{{l.ordinal}} · {{l.title}}<small v-if="l.kind==='ASSESSMENT'"> · 课程测验</small></span><button v-if="studying||l.preview" @click="open(l)">{{studying?'学习':'试看'}}</button><span v-else>需学习权益</span></div><div v-if="lesson" class="panel inner"><h3>{{lesson.title}}</h3><p class="content">{{text}}</p><video v-if="!mediaError" ref="video" :key="path" :src="'/api'+path+'/media'" controls preload="metadata" @loadedmetadata="resumeVideo" @play="start" @pause="stop();heartbeat(false)" @error="mediaError=true"></video><p v-else class="muted">本节未配置视频或媒体暂不可用，文本仍可学习。</p><template v-if="studying"><p>服务端记录有效学习时长：{{observed}}秒</p><label>个人笔记<textarea v-model="note"></textarea></label><button @click="saveNote">保存笔记</button></template></div></section></template></fieldset></template>