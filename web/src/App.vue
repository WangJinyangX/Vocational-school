<script setup lang="ts">
import {computed,onMounted,reactive,ref} from 'vue'
import {api, type Account} from './api'
import Learning from './Learning.vue'
import Author from './Author.vue'
import Classroom from './Classroom.vue'
import Operations from './Operations.vue'
import History from './History.vue'
import CourseCommunity from './CourseCommunity.vue'
const user=ref<Account|null>(null),page=ref('catalog'),error=ref(''),message=ref(''),busy=ref(false),registering=ref(false)
const login=reactive({username:'',password:''}),password=reactive({current:'',next:''})
const labels:Record<string,string>={catalog:'课程目录',library:'我的学习',orders:'模拟订单',classes:'班级教学',author:'课程管理',operations:'运营总览',users:'账号管理',notices:'通知与积分',community:'课程考试与问答',history:'历史资料',profile:'账户设置'}
const nav=computed(()=>!user.value?['catalog']:user.value.role==='STUDENT'?['catalog','library','orders','classes','notices','community','history','profile']:user.value.role==='TEACHER'?['operations','author','classes','notices','community','history','profile']:['operations','author','users','classes','orders','notices','community','history','profile'])
async function run(fn:()=>Promise<void>){busy.value=true;error.value='';message.value='';try{await fn()}catch(e){error.value=e instanceof Error?e.message:'请求失败'}finally{busy.value=false}}
async function authenticate(){await run(async()=>{if(registering.value)await api('/register','POST',login);await api('/session','POST',new URLSearchParams(login));user.value=await api('/me');login.password='';page.value='catalog';registering.value=false})}
async function logout(){await run(async()=>{await api('/logout','POST');user.value=null;page.value='catalog'})}
async function changePassword(){await run(async()=>{await api('/me/password','PUT',password);password.current='';password.next='';user.value=null;page.value='catalog';message.value='密码已修改，请重新登录'})}
onMounted(async()=>{try{user.value=await api('/me')}catch{}})
</script>
<template><header class="top"><div class="brand"><span>职</span><div>职学堂<small>技能学习 · 班级成长</small></div></div><div class="identity" v-if="user"><span>{{user.username}} · {{user.role==='ADMIN'?'管理员':user.role==='TEACHER'?'教师':'学生'}}</span><button class="quiet" @click="logout">退出</button></div><span v-else class="identity">独立学习空间</span></header><div class="layout"><aside><p class="eyebrow">我的工作区</p><nav><button v-for="item in nav" :key="item" :class="{active:item===page}" @click="page=item">{{labels[item]}}</button></nav><p class="sidefoot">合成演示环境<br>不连接真实支付与通知</p></aside><main><div v-if="error" class="alert" role="alert">{{error}} <button @click="error=''">关闭</button></div><div v-if="message" class="success" role="status">{{message}}</div>
<div v-if="!user" class="welcome"><div><p class="eyebrow">从技能出发</p><h1>把今天的练习<br>变成明天的能力。</h1><p>浏览公开课程，登录后开启学习记录和班级任务。</p></div><form @submit.prevent="authenticate" class="login"><h2>{{registering?'注册学生账号':'账号登录'}}</h2><label>账号<input required v-model="login.username" autocomplete="username"></label><label>密码<input required v-model="login.password" type="password" :autocomplete="registering?'new-password':'current-password'"></label><button :disabled="busy">{{registering?'注册并登录':'登录'}}</button><button type="button" class="quiet" @click="registering=!registering">{{registering?'返回登录':'创建学生账号'}}</button></form></div>
<h1 v-if="user">{{labels[page]}}</h1><Learning v-if="['catalog','library','orders'].includes(page)" :key="page+'-'+user?.id" :page="page" :user="user" @navigate="page=$event"/><Author v-if="page==='author'" :user="user!"/><Classroom v-if="page==='classes'" :user="user!"/><Operations v-if="['operations','users','notices'].includes(page)" :key="page" :page="page" :user="user!"/><CourseCommunity v-if="page==='community'&&user" :key="user.id" :user="user"/><History v-if="page==='history'&&user" :key="user.id" :user="user"/><form v-if="page==='profile'" class="panel narrow" @submit.prevent="changePassword"><h3>修改密码</h3><label>当前密码<input v-model="password.current" type="password" required></label><label>新密码<input v-model="password.next" type="password" required minlength="12"></label><button>更新并重新登录</button></form></main></div></template>