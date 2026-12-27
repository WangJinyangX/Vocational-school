import {origin} from './origin'
import {test,expect,type BrowserContext,type Page} from '@playwright/test'
const admin=process.env.VOC_E2E_ADMIN_USERNAME??''
const adminPassword=process.env.VOC_E2E_ADMIN_PASSWORD??''
if(process.env.VOC_E2E_ISOLATED!=='true'||!admin||!adminPassword)throw new Error('Requires an isolated synthetic instance and administrator')
const original='Synthetic-pass-123',next='Synthetic-recovered-456'
async function isolated(context:BrowserContext){
  await context.route('**/*',route=>{
    const url=new URL(route.request().url())
    return url.origin===origin?route.continue():route.abort()
  })
}
async function signIn(page:Page,username:string,password:string,register=false){
  await page.goto('/')
  if(register)await page.getByRole('button',{name:'创建学生账号'}).click()
  await page.getByLabel('账号',{exact:true}).fill(username)
  await page.getByLabel('密码',{exact:true}).fill(password)
  await page.getByRole('button',{name:register?'注册并登录':'登录',exact:true}).click()
  await expect(page.getByRole('button',{name:'退出'})).toBeVisible()
}
test('verified administrator assists password recovery through normal UI',async({browser})=>{
  const student='recovery-'+Date.now().toString(36)
  const ac=await browser.newContext(),sc=await browser.newContext(),rc=await browser.newContext()
  try{
    await Promise.all([isolated(ac),isolated(sc),isolated(rc)])
    const a=await ac.newPage(),s=await sc.newPage(),r=await rc.newPage()
    await signIn(s,student,original,true)
    await signIn(a,admin,adminPassword)
    await a.getByRole('button',{name:'账号管理',exact:true}).click()
    await a.locator('.row').filter({hasText:student}).getByRole('button',{name:'辅助恢复密码'}).click()
    const panel=a.getByRole('region',{name:'管理员辅助恢复密码'})
    await expect(panel.getByRole('button',{name:'签发一次性恢复码'})).toBeDisabled()
    await panel.getByLabel('管理员当前密码').fill(adminPassword)
    await panel.getByLabel('已通过可信方式核验本人身份').check()
    await panel.getByRole('button',{name:'签发一次性恢复码'}).click()
    const issued=panel.locator('output')
    await expect(issued).toBeVisible()
    const code=(await issued.textContent())??''
    expect(code).toHaveLength(43)
    await panel.getByRole('button',{name:'隐藏恢复码'}).click()
    await expect(issued).toHaveCount(0)
    await r.goto('/')
    await r.getByRole('button',{name:'忘记密码'}).click()
    await expect(r.getByText(/系统不发送短信或邮件/)).toBeVisible()
    await r.getByLabel('恢复码',{exact:true}).fill(code)
    await r.getByLabel('新密码',{exact:true}).fill(next)
    await r.getByLabel('确认新密码',{exact:true}).fill(next)
    await r.getByRole('button',{name:'确认恢复'}).click()
    await expect(r.getByRole('status')).toContainText('密码已更新')
    // An earlier authenticated student session cannot survive recovery.
    expect(await s.evaluate(async()=> (await fetch('/api/me')).status)).toBe(401)
    await signIn(r,student,next)
    await r.getByRole('button',{name:'退出'}).click()
    await r.getByRole('button',{name:'忘记密码'}).click()
    await r.getByLabel('恢复码',{exact:true}).fill(code)
    await r.getByLabel('新密码',{exact:true}).fill(original)
    await r.getByLabel('确认新密码',{exact:true}).fill(original)
    await r.getByRole('button',{name:'确认恢复'}).click()
    await expect(r.getByRole('alert')).toContainText('恢复未完成')
    await r.getByRole('button',{name:'返回登录'}).click()
    await signIn(r,student,next)
  }finally{await Promise.all([ac.close(),sc.close(),rc.close()])}
})
