<script setup lang="ts">
import {useAction} from './useAction'
import {onMounted,ref} from 'vue'
import {api,yuan,type Account,type Course} from './api'
const props=defineProps<{user:Account}>()
type Entry={id:string;course:string|null;courseTitle:string|null;lesson:string|null;kind:string;title:string;body:string;state:string|null;occurredAt:string|null;amountMinor:number|null;quantity:number|null;relatedReference:string|null}
type Note={id:string;course:string;courseTitle:string;lesson:string|null;lessonTitle:string|null;momentSecond:number|null;body:string;revision:number;createdAt:string|null;editedAt:string|null}
type Profile={id:string;displayName:string|null;phone:string|null}
const scope=ref<'mine'|'notes'|'course'|'admin'>('mine'),page=ref(0),size=30,kind=ref(''),selected=ref(''),entries=ref<Entry[]>([]),notes=ref<Note[]>([]),courses=ref<Course[]>([])
const profile=ref<Profile|null>(null),users=ref<Account[]>([]),selectedUser=ref(''),masked=ref<Profile|null>(null)
const kinds:Record<string,string>={ENROLLMENT:'报名',PROGRESS:'学习进度',ORDER:'订单',PAYMENT:'模拟支付',REFUND:'退款',COUPON:'优惠券',REWARD:'积分',SIGN_IN:'签到',ACHIEVEMENT:'成就',MILESTONE:'学习里程碑',RANK:'历史排名',NOTICE:'通知',AUDIT:'审计',RECONCILIATION:'历史对账',ASSESSMENT:'考试'}
const {busy,error,run}=useAction()
async function readHistory(){
  entries.value=[]
  notes.value=[]
  const query='?page='+page.value+'&size='+size
  if(scope.value==='notes'){
    notes.value=await api('/history/notes'+query)
    return
  }
  if(scope.value==='course'&&!selected.value)return
  const path=scope.value==='course'?'course/'+selected.value:scope.value
  entries.value=await api('/history/'+path+query+(kind.value?'&kind='+encodeURIComponent(kind.value):''))
}
function load(){return run(readHistory)}
async function change(next:typeof scope.value){scope.value=next;page.value=0;kind.value='';await load()}
async function move(delta:number){page.value=Math.max(0,page.value+delta);await load()}
async function viewProfile(){
  masked.value=null
  if(selectedUser.value)await run(async()=>{masked.value=await api('/admin/accounts/'+selectedUser.value+'/profile')})
}
onMounted(()=>run(async()=>{
  profile.value=await api('/me/profile')
  if(props.user.role!=='STUDENT'){
    courses.value=await api('/teaching/courses')
    selected.value=courses.value[0]?.id??''
  }
  if(props.user.role==='ADMIN')users.value=await api('/admin/accounts')
  await readHistory()
}))
</script>
<template><fieldset class="workspace" :disabled="busy" :aria-busy="busy" aria-label="历史资料">
<section class="panel"><h3>原有资料与历史记录</h3><p class="muted">历史记录不产生新的付款、通知或学习权益。已过期课程的个人记录仍可本人查看，原视频访问继续受有效学习权益控制。</p>
<div v-if="profile?.displayName||profile?.phone" class="panel inner"><h4>我的账户资料</h4><p v-if="profile.displayName">姓名：{{profile.displayName}}</p><p v-if="profile.phone">手机：{{profile.phone}}</p></div>
<div class="filters"><button @click="change('mine')">我的历史</button><button v-if="user.role==='STUDENT'" @click="change('notes')">历史笔记</button><button v-if="user.role!=='STUDENT'" @click="change('course')">负责课程历史</button><button v-if="user.role==='ADMIN'" @click="change('admin')">管理与对账历史</button></div>
<div v-if="scope==='course'" class="filters"><label>课程<select v-model="selected" @change="page=0;load()"><option v-for="c in courses" :key="c.id" :value="c.id">{{c.title}}</option></select></label></div>
<div v-if="scope!=='notes'" class="filters"><label>类型<select v-model="kind" @change="page=0;load()"><option value="">全部</option><option v-for="(label,value) in kinds" :key="value" :value="value">{{label}}</option></select></label></div>
<div v-if="error" class="alert" role="alert">{{error}}</div>
<template v-if="scope==='notes'"><article v-for="n in notes" :key="n.id" class="panel inner"><h4>{{n.courseTitle}}</h4><p>{{n.lessonTitle??'原小节无法对应，保留原笔记'}}<span v-if="n.momentSecond!==null"> · {{n.momentSecond}} 秒</span></p><p class="content">{{n.body}}</p><small>{{n.editedAt??n.createdAt??'原时间未提供'}}</small></article><p v-if="!notes.length&&!busy&&!error" class="empty">没有历史笔记。</p></template>
<template v-else><article v-for="e in entries" :key="e.id" class="panel inner"><small>{{kinds[e.kind]??e.kind}}<span v-if="e.state"> · {{e.state}}</span></small><h4>{{e.title}}</h4><p v-if="e.courseTitle">{{e.courseTitle}}</p><p class="content">{{e.body}}</p><p v-if="e.amountMinor!==null">金额：¥{{yuan(e.amountMinor)}}</p><p v-if="e.quantity!==null">数值：{{e.quantity}}</p><p v-if="e.relatedReference">原业务参考：{{e.relatedReference}}</p><small>{{e.occurredAt??'原时间未提供'}}</small></article><p v-if="!entries.length&&!busy&&!error" class="empty">没有对应历史记录。</p></template>
<div class="filters"><button :disabled="page<=0||busy" @click="move(-1)">上一页</button><span>第 {{page+1}} 页</span><button :disabled="busy||(scope==='notes'?notes:entries).length<size" @click="move(1)">下一页</button></div>
</section>
<section v-if="user.role==='ADMIN'" class="panel"><h3>账户资料核查</h3><label>账号<select v-model="selectedUser" @change="viewProfile"><option value="">选择账号</option><option v-for="u in users" :key="u.id" :value="u.id">{{u.username}}</option></select></label><div v-if="masked"><p>姓名：{{masked.displayName??'未提供'}}</p><p>手机号：{{masked.phone??'未提供'}}</p></div><p class="muted">管理员仅看手机号掩码，不可读取学生私人笔记。</p></section>
</fieldset></template>
