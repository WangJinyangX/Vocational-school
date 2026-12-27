<script setup lang="ts">
import {useAction} from './useAction'
import {computed,onMounted,reactive,ref} from 'vue'
import {api,ApiError,type Account} from './api'
import Learning from './Learning.vue'
import Author from './Author.vue'
import Classroom from './Classroom.vue'
import Operations from './Operations.vue'
import History from './History.vue'
import CourseCommunity from './CourseCommunity.vue'
const user=ref<Account|null>(null),page=ref('catalog'),registering=ref(false),recovering=ref(false)
const login=reactive({username:'',password:''}),password=reactive({current:'',next:''}),recovery=reactive({code:'',next:'',confirm:''})
const labels:Record<string,string>={catalog:'课程目录',library:'我的学习',orders:'模拟订单',classes:'班级教学',author:'课程管理',operations:'运营总览',users:'账号管理',notices:'通知与积分',community:'课程考试与问答',history:'历史资料',profile:'账户设置'}
const nav=computed(()=>!user.value?['catalog']:user.value.role==='STUDENT'?['catalog','library','orders','classes','notices','community','history','profile']:user.value.role==='TEACHER'?['operations','author','classes','notices','community','history','profile']:['operations','author','users','classes','orders','notices','community','history','profile'])
const {busy,error,message,run}=useAction()
const validNewPassword=(value:string)=>value.length>=12&&new TextEncoder().encode(value).length<=72
function changeEntry(mode:'login'|'register'|'recovery'){
  if(busy.value)return
  registering.value=mode==='register';recovering.value=mode==='recovery'
  login.password='';recovery.code='';recovery.next='';recovery.confirm='';error.value='';message.value=''
}
async function authenticate(){await run(async()=>{
  if(registering.value){
    if(!/^[a-z0-9][a-z0-9_.-]{2,79}$/.test(login.username)||!validNewPassword(login.password))
      throw new Error('请使用3–80位小写字母或数字开头的账号；密码至少12字符且不超过72字节')
    try{await api('/register','POST',login)}catch(e){
      if(e instanceof ApiError&&(e.status===400||e.status===409))throw new Error('无法创建账号，请检查格式或换一个符合要求的账号')
      throw e
    }
    registering.value=false
  }
  try{await api('/session','POST',new URLSearchParams(login))}catch(e){
    if(e instanceof ApiError&&e.status===401)throw new Error('账号或密码不正确，或账号不可用。请确认原用户名或手机号，也可联系管理员辅助恢复。')
    throw e
  }
  await loadAccount();login.password='';registering.value=false
})}
async function completeRecovery(){await run(async()=>{
  if(!validNewPassword(recovery.next)||recovery.next!==recovery.confirm)throw new Error('请确认两次新密码一致，至少12字符且不超过72字节')
  try{await api('/password-recovery/complete','POST',{code:recovery.code,next:recovery.next})}
  catch(e){if(e instanceof ApiError&&e.status===400)throw new Error('恢复未完成，请检查恢复码和新密码，或联系已核验身份的管理员');throw e}
  recovery.code='';recovery.next='';recovery.confirm='';recovering.value=false;registering.value=false
  message.value='密码已更新，请使用原账号和新密码登录'
})}
async function loadAccount(){
  user.value=await api('/me')
  page.value=nav.value[0]
}
async function logout(){await run(async()=>{await api('/logout','POST');password.current='';password.next='';user.value=null;page.value='catalog'})}
async function changePassword(){await run(async()=>{await api('/me/password','PUT',password);password.current='';password.next='';user.value=null;page.value='catalog';message.value='密码已修改，请重新登录'})}
onMounted(()=>run(async()=>{
  try{await loadAccount()}
  catch(e){if(!(e instanceof ApiError&&e.status===401))throw e}
}))
</script>
<template><header class="top"><div class="brand"><span>职</span><div>职学堂<small>技能学习 · 班级成长</small></div></div><div class="identity" v-if="user"><span>{{user.username}} · {{user.role==='ADMIN'?'管理员':user.role==='TEACHER'?'教师':'学生'}}</span><button class="quiet" :disabled="busy" @click="logout">退出</button></div><span v-else class="identity">独立学习空间</span></header><div class="layout"><aside><p class="eyebrow">我的工作区</p><nav><button :disabled="busy" v-for="item in nav" :key="item" :class="{active:item===page}" @click="page=item">{{labels[item]}}</button></nav><p class="sidefoot">合成演示环境<br>不连接真实支付与通知</p></aside><main><div v-if="error" class="alert" role="alert">{{error}} <button @click="error=''">关闭</button></div><div v-if="message" class="success" role="status">{{message}}</div>
<div v-if="!user" class="welcome"><div><p class="eyebrow">从技能出发</p><h1>把今天的练习<br>变成明天的能力。</h1><p>浏览公开课程，登录后开启学习记录和班级任务。</p></div><form v-if="!recovering" @submit.prevent="authenticate" class="login"><h2>{{registering?'注册学生账号':'账号登录'}}</h2><p class="muted" v-if="registering">账号3–80位，小写字母或数字开头，可含小写字母、数字、下划线、点或横线。新密码至少12字符且不超过72字节。</p><p class="muted" v-else>使用原用户名（区分大小写）或已迁入账号的原手机号登录。</p><label>账号<input :disabled="busy" required v-model="login.username" autocomplete="username"></label><label>密码<input :disabled="busy" required v-model="login.password" type="password" :autocomplete="registering?'new-password':'current-password'"></label><button :disabled="busy">{{registering?'注册并登录':'登录'}}</button> <button type="button" class="quiet" :disabled="busy" @click="changeEntry(registering?'login':'register')">{{registering?'返回登录':'创建学生账号'}}</button> <button v-if="!registering" type="button" class="quiet" :disabled="busy" @click="changeEntry('recovery')">忘记密码</button></form><form v-else @submit.prevent="completeRecovery" class="login"><h2>管理员辅助恢复密码</h2><p class="muted">请通过已有可信渠道联系能够正常登录的管理员，当面或通过既有可信方式完成身份核验后，取得15分钟一次性恢复码。系统不发送短信或邮件；没有可用的可信管理员时，不能在此自助重置。</p><label>恢复码<input :disabled="busy" required type="password" autocomplete="off" v-model="recovery.code"></label><label>新密码<input :disabled="busy" required type="password" autocomplete="new-password" v-model="recovery.next"></label><label>确认新密码<input :disabled="busy" required type="password" autocomplete="new-password" v-model="recovery.confirm"></label><p class="muted">至少12字符，不超过72字节；不要分享恢复码。</p><button :disabled="busy">确认恢复</button> <button type="button" class="quiet" :disabled="busy" @click="changeEntry('login')">返回登录</button></form></div>
<h1 v-if="user">{{labels[page]}}</h1><Learning v-if="['catalog','library','orders'].includes(page)" :key="page+'-'+user?.id" :page="page" :user="user" @navigate="page=$event"/><Author v-if="page==='author'" :user="user!"/><Classroom v-if="page==='classes'" :user="user!"/><Operations v-if="['operations','users','notices'].includes(page)" :key="page" :page="page" :user="user!"/><CourseCommunity v-if="page==='community'&&user" :key="user.id" :user="user"/><History v-if="page==='history'&&user" :key="user.id" :user="user"/><form v-if="page==='profile'" class="panel narrow" @submit.prevent="changePassword"><h3>修改密码</h3><label>当前密码<input :disabled="busy" v-model="password.current" type="password" required></label><label>新密码<input :disabled="busy" v-model="password.next" type="password" required minlength="12"></label><button :disabled="busy">更新并重新登录</button></form></main></div></template>