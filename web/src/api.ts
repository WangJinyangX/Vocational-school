export type Role='STUDENT'|'TEACHER'|'ADMIN'
export type Account={id:string;username:string;role:Role;active:boolean}
export type Category={id:string;parentId:string|null;name:string}
export type Course={id:string;title:string;description:string;categoryId:string;difficulty:string;durationMinutes:number;minorPrice:number;instructor?:string;preview?:boolean;version?:number;publicState?:string;draftState?:string;hasCover?:boolean;saleOpen?:boolean;revision?:number}
export type Lesson={id:string;ordinal:number;title:string;preview:boolean;studyText?:string;text?:string;chapter?:string|null;kind?:string}
export type TextHit={courseId:string;courseTitle:string;lessonId:string;lessonTitle:string;chapter:string|null;ordinal:number;revision:number;excerpt:string}
export type Order={id:string;course:string;state:string;quotedMinor:number;currency:string;listMinor:number;discountMinor:number;discountCode:string|null;historical:boolean}
export type Cohort={id:string;title:string;course:string;teacher:string}
export type Task={id:string;title:string;instructions:string;due:string;kind:string;state:string;allowRevision:boolean}
export type Submission={id:string;learner:string;body:string;state:string;revision:number;score:number|null;feedback:string|null}
export type Question={id:string;ordinal:number;prompt:string;a:string;b:string;c:string;d:string}
export type Answer={question:string;chosen:string}
export type Discussion={id:string;learner:string;body:string;response:string|null}
export class ApiError extends Error{constructor(public status:number,message:string){super(message)}}
export async function api<T>(url:string,method='GET',body?:unknown):Promise<T>{
  const headers:Record<string,string>={}
  if(method!=='GET'){const csrf=await fetch('/api/csrf',{credentials:'same-origin'});if(!csrf.ok)throw new ApiError(csrf.status,'无法取得请求凭证');const data=await csrf.json();headers[data.headerName]=data.token}
  let payload:BodyInit|undefined
  if(body instanceof FormData||body instanceof URLSearchParams)payload=body
  else if(body!==undefined){headers['Content-Type']='application/json';payload=JSON.stringify(body)}
  const response=await fetch('/api'+url,{method,headers,body:payload,credentials:'same-origin'})
  if(!response.ok){let message='请求失败（'+response.status+'）';try{const error=await response.json();if(error.detail)message=error.detail}catch{}throw new ApiError(response.status,message)}
  const text=await response.text();return(text?JSON.parse(text):undefined) as T
}
export const yuan=(n:number)=>(n/100).toFixed(2)
export const readable=(s:string)=>({PENDING:'待模拟支付',PAID:'已模拟支付',REFUNDED:'已退款',CANCELLED:'已取消',DRAFT:'草稿',PUBLISHED:'已发布',WITHDRAWN:'已撤下',REVIEW:'待审核',EDITING:'编辑中',APPROVED:'已审核',SUBMITTED:'已提交',GRADED:'已评分',RELEASED:'结果已发布',OPEN:'开放中'} as Record<string,string>)[s]??s
