import {ref} from 'vue'

export function useAction(){
  const busy=ref(false),error=ref(''),message=ref('')
  async function run(action:()=>Promise<void>,success?:string){
    if(busy.value)return
    busy.value=true
    error.value=''
    message.value=''
    try{
      await action()
      if(success)message.value=success
    }catch(e){
      error.value=e instanceof Error?e.message:'请求失败'
    }finally{
      busy.value=false
    }
  }
  return {busy,error,message,run}
}
