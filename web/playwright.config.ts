import {defineConfig} from '@playwright/test'
export default defineConfig({testDir:'./e2e',workers:1,fullyParallel:false,timeout:150000,use:{baseURL:'http://127.0.0.1:18174',browserName:'chromium',actionTimeout:10000,launchOptions:{executablePath:process.env.VOC_CHROMIUM_PATH||undefined},viewport:{width:1360,height:850},trace:'retain-on-failure'},reporter:'line'})
