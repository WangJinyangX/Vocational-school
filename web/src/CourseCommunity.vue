<script setup lang="ts">
import {useAction} from './useAction'
import {onMounted,ref,computed} from 'vue'
import {api,type Account} from './api'
type Paper={id:string;title:string;state:string;revision:number;total:number}
type Attempt={id:string;assessment:string;learner:string;state:string;revision:number;score:number|null;passed:boolean|null;blocked:string|null}
type Question={id:string;ordinal:number;prompt:string;kind:string;maxScore:number;options:string[]}
type Answer={question:string;text:string|null;selected:number[]}
type Response={question:string;draft:string|null;submitted:string|null;selected:number[];score:number|null;feedback:string|null}
type View={paper:Paper;attempt:Attempt;questions:Question[];responses:Response[];canContinue:boolean}
type Discussion={id:string;course:string;title:string;body:string;author:string|null;own:boolean;hidden:boolean;anonymous:boolean;accepted:string|null}
type Reply={id:string;body:string;author:string|null;own:boolean;hidden:boolean;historicalLikes:number|null;historicalLikesVersion:number|null}
type Detail={question:Discussion;replies:Reply[];canReply:boolean;canAccept:boolean}
type ArchiveQuestion={id:string;prompt:string;sourceKind:string;options:string[];answer:string|null;analysis:string|null;maxScore:number|null}
type HistoricalGrader={id:string;username:string}
type CourseChoice={id?:string;course?:string;title:string;canStudy?:boolean}
const props=defineProps<{user:Account}>(),student=computed(()=>props.user.role==='STUDENT')
const courses=ref<CourseChoice[]>([]),course=ref(''),papers=ref<Paper[]>([]),attempts=ref<Attempt[]>([]),view=ref<View|null>(null)
const archive=ref<ArchiveQuestion[]>([]),graders=ref<HistoricalGrader[]>([])
const responses=ref<Record<string,Answer>>({}),grades=ref<Record<string,{question:string;score:number;feedback:string}>>({})
const threads=ref<Discussion[]>([]),detail=ref<Detail|null>(null),title=ref(''),body=ref(''),replyBody=ref(''),anonymous=ref(false),anonymousReply=ref(false)
const paperTitle=ref(''),pass=ref(60),newQuestions=ref<{prompt:string;kind:string;maxScore:number;optionsText:string;keyText:string}[]>([])
const {busy,error,run}=useAction()
async function load(){courses.value=(await api<CourseChoice[]>(student.value?'/study':'/teaching/courses')).filter(x=>x.canStudy!==false);if(student.value){attempts.value=await api('/course-assessments/mine');threads.value=await api('/course-discussions/mine')}}
async function selectCourse(){await run(async()=>{view.value=null;detail.value=null;papers.value=[];archive.value=[];graders.value=[]
  threads.value=[];replyBody.value='';anonymousReply.value=false;title.value='';body.value='';anonymous.value=false
  if(!student.value){attempts.value=[];paperTitle.value='';newQuestions.value=[];pass.value=60}
  if(course.value){papers.value=await api('/course-assessments/course/'+course.value);threads.value=await api('/course-discussions/course/'+course.value);if(!student.value)archive.value=await api('/course-assessments/course/'+course.value+'/archive')}else await load()})}
function apply(v:View){
  const pending=view.value?.attempt.id===v.attempt.id?grades.value:{}
  view.value=v
  attempts.value=attempts.value.map(a=>a.id===v.attempt.id?v.attempt:a)
  responses.value={}
  grades.value={}
  for(const q of v.questions){
    const r=v.responses.find(x=>x.question===q.id)
    responses.value[q.id]={question:q.id,text:r?.draft??r?.submitted??(q.kind==='TEXT'?'':null),selected:r?.selected??[]}
    if(q.kind==='TEXT'&&r?.score==null){
      grades.value[q.id]=pending[q.id]??{question:q.id,score:0,feedback:''}
    }
  }
}
async function readAttempt(id:string){await run(async()=>{view.value=null;apply(await api('/course-assessments/attempt/'+id))})}
async function selectPaper(id:string){await run(async()=>{view.value=null;if(student.value){const a=await api<{id:string}>('/course-assessments/paper/'+id+'/start','POST');apply(await api('/course-assessments/attempt/'+a.id));attempts.value=await api('/course-assessments/mine')}else{attempts.value=[];graders.value=[];attempts.value=await api('/course-assessments/paper/'+id+'/attempts');graders.value=await api('/course-assessments/paper/'+id+'/historical-graders')}})}
async function save(submit:boolean){if(!view.value)return;await run(async()=>{const v=view.value!;apply(await api('/course-assessments/attempt/'+v.attempt.id+(submit?'/submit':'/draft'),submit?'POST':'PUT',{revision:v.attempt.revision,answers:Object.values(responses.value)}))})}
function toggle(q:Question,i:number){const a=responses.value[q.id];if(!a)return;a.selected=q.kind==='SINGLE_CHOICE'?[i]:a.selected.includes(i)?a.selected.filter(x=>x!==i):[...a.selected,i]}
async function grade(q:Question){if(!view.value)return;await run(async()=>{const v=view.value!;apply(await api('/course-assessments/attempt/'+v.attempt.id+'/grade','POST',{revision:v.attempt.revision,grades:[grades.value[q.id]]}))})}
function addQuestion(){newQuestions.value.push({prompt:'',kind:'TEXT',maxScore:10,optionsText:'',keyText:''})}
async function createPaper(){await run(async()=>{await api('/course-assessments/course/'+course.value,'POST',{title:paperTitle.value,lesson:null,passPercent:pass.value,questions:newQuestions.value.map(q=>({prompt:q.prompt,kind:q.kind,maxScore:q.maxScore,options:q.kind==='TEXT'?[]:q.optionsText.split('\n').map(x=>x.trim()).filter(Boolean),correct:q.kind==='TEXT'?[]:q.keyText.split(',').map(x=>Number(x.trim())-1)}))});papers.value=await api('/course-assessments/course/'+course.value);paperTitle.value='';newQuestions.value=[]})}
async function readThread(id:string){await run(async()=>{detail.value=null;replyBody.value='';anonymousReply.value=false;detail.value=await api('/course-discussions/'+id)})}
async function ask(){await run(async()=>{const r=await api<{id:string}>('/course-discussions/course/'+course.value,'POST',{lesson:null,title:title.value,body:body.value,anonymous:anonymous.value});replyBody.value='';anonymousReply.value=false;detail.value=await api('/course-discussions/'+r.id);threads.value=await api('/course-discussions/course/'+course.value);title.value='';body.value='';anonymous.value=false})}
async function reply(){if(!detail.value)return;await run(async()=>{const id=detail.value!.question.id;await api('/course-discussions/'+id+'/reply','POST',{body:replyBody.value,parent:null,anonymous:anonymousReply.value});detail.value=await api('/course-discussions/'+id);replyBody.value='';anonymousReply.value=false})}
async function accept(id:string){if(!detail.value)return;await run(async()=>{detail.value=await api('/course-discussions/'+detail.value!.question.id+'/accept','POST',{reply:id})})}
onMounted(()=>void run(load))
</script>
<template><fieldset class="workspace" :disabled="busy" :aria-busy="busy" aria-label="课程考试与问答">
  <section class="panel">
    <div v-if="error" class="alert" role="alert">{{error}}</div>
    <label>课程<select v-model="course" @change="selectCourse"><option value="">我的历史记录</option><option v-for="c in courses" :key="c.id??c.course" :value="c.id??c.course">{{c.title}}</option></select></label>
    <h2>课程考试</h2><p class="muted">课程考试独立于班级考试。历史分数、反馈和草稿按原状态保留。</p>
    <div v-for="p in papers" :key="p.id" class="row"><span>{{p.title}} · {{p.total}} 分 · 版本 {{p.revision}} · {{p.state}}</span><button :disabled="student&&p.state!=='AVAILABLE'" @click="selectPaper(p.id)">{{student?'开始或继续':'查看答卷'}}</button></div>
    <div v-if="!student&&course" class="panel inner">
      <h3>创建新课程试卷</h3><label>试卷标题<input v-model="paperTitle"></label><label>及格百分比<input v-model.number="pass" type="number" min="0" max="100"></label>
      <div v-for="(q,i) in newQuestions" :key="i" class="panel inner">
        <label>第 {{i+1}} 题<textarea v-model="q.prompt"></textarea></label><label>题型<select v-model="q.kind"><option value="TEXT">主观题</option><option value="SINGLE_CHOICE">单选</option><option value="MULTI_CHOICE">多选</option></select></label><label>分值<input type="number" min="1" v-model.number="q.maxScore"></label>
        <template v-if="q.kind!=='TEXT'"><label>选项（每行一个）<textarea v-model="q.optionsText"></textarea></label><label>正确选项序号（逗号分隔）<input v-model="q.keyText"></label></template>
        <button class="quiet" @click="newQuestions.splice(i,1)">移除</button>
      </div><button class="quiet" @click="addQuestion">添加题目</button><button :disabled="busy||!paperTitle||!newQuestions.length" @click="createPaper">保存试卷</button>
    </div>
    <details v-if="!student&&archive.length"><summary>原有题库（授权教学者可见）</summary><div v-for="q in archive" :key="q.id" class="panel inner"><h4>{{q.prompt}}</h4><p>{{q.sourceKind}} · {{q.maxScore??"未提供"}} 分</p><p v-for="opt in q.options" :key="opt">{{opt}}</p><p>原答案：{{q.answer??"未提供"}}</p><p>原解析：{{q.analysis??"未提供"}}</p></div></details><p v-if="!student&&graders.length">原阅卷教师：{{graders.map(g=>g.username).join("、")}}</p><h3>{{student?'我的历史与当前答卷':'所选试卷答卷'}}</h3><div v-for="a in attempts" :key="a.id" class="row"><span>{{a.state}} · {{a.score===null?'未评分':a.score+' 分'}} · {{a.blocked?'历史待确认':''}}</span><button @click="readAttempt(a.id)">查看</button></div>
    <div v-if="view" class="panel inner"><h3>{{view.paper.title}}</h3><p>{{view.attempt.state}} · {{view.attempt.score===null?'未评分':view.attempt.score+' / '+view.paper.total}}</p>
      <p v-if="view.attempt.blocked" class="muted">原答卷与本人草稿已保留，原题型或评阅规则尚待教师确认，目前不能续答或自动评分。</p>
      <div v-for="q in view.questions" :key="q.id" class="panel inner"><h4>{{q.ordinal}}. {{q.prompt}}（{{q.maxScore}} 分）</h4>
        <div v-for="(opt,i) in q.options" :key="i" class="row"><span>{{opt}}</span><input v-if="view.canContinue" type="checkbox" :checked="responses[q.id]?.selected.includes(i)" @change="toggle(q,i)"></div>
        <textarea v-if="view.canContinue&&q.kind==='TEXT'" v-model="responses[q.id]!.text"></textarea>
        <p v-else-if="!view.canContinue" class="content">{{responses[q.id]?.text??''}}</p><p v-if="view.responses.find(r=>r.question===q.id)?.selected.length">已选：{{view.responses.find(r=>r.question===q.id)?.selected.map(n=>n+1).join(', ')}}</p>
        <p v-if="view.responses.find(r=>r.question===q.id)?.score!=null">原有或已评得分：{{view.responses.find(r=>r.question===q.id)?.score}}</p><p>{{view.responses.find(r=>r.question===q.id)?.feedback}}</p>
        <div v-if="!student&&view.attempt.state==='SUBMITTED'&&q.kind==='TEXT'&&view.responses.find(r=>r.question===q.id)?.score==null"><label>得分<input type="number" min="0" :max="q.maxScore" v-model.number="grades[q.id]!.score"></label><label>评语<textarea v-model="grades[q.id]!.feedback"></textarea></label><button @click="grade(q)">确认评分</button></div>
      </div><div v-if="view.canContinue"><button class="quiet" @click="save(false)">保存草稿</button><button @click="save(true)">提交答卷</button></div>
    </div>
  </section>
  <section class="panel"><h2>课程问答</h2>
    <div v-for="q in threads" :key="q.id" class="row"><span>{{q.title}} · {{q.author??'匿名'}}</span><button @click="readThread(q.id)">查看</button></div>
    <div v-if="course" class="panel inner"><label>问题标题<input v-model="title"></label><label>描述<textarea v-model="body"></textarea></label><label><input type="checkbox" v-model="anonymous">匿名展示</label><button @click="ask" :disabled="!title||!body||busy">发布课程问题</button></div>
    <div v-if="detail" class="panel inner"><h3>{{detail.question.title}}</h3><p>{{detail.question.body}}</p>
      <div v-for="r in detail.replies" :key="r.id" class="row"><span>{{r.author??'匿名'}}：{{r.body}} <small v-if="r.historicalLikes!=null">原点赞 {{r.historicalLikes}}</small> <strong v-if="detail.question.accepted===r.id">已采纳</strong></span><button v-if="detail.canAccept&&!r.hidden" @click="accept(r.id)">采纳</button></div>
      <template v-if="detail.canReply"><label>回复<textarea v-model="replyBody"></textarea></label><label><input type="checkbox" v-model="anonymousReply">匿名回复</label><button :disabled="!replyBody||busy" @click="reply">回复</button></template><p v-else class="muted">历史记录，仅供阅读。</p>
    </div>
  </section>
</fieldset></template>
