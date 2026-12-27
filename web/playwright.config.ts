import {origin} from './e2e/origin'
import {defineConfig} from '@playwright/test'
export default defineConfig({testDir:'./e2e',workers:1,fullyParallel:false,timeout:150000,use:{baseURL:origin,browserName:'chromium',actionTimeout:10000,launchOptions:{executablePath:process.env.VOC_CHROMIUM_PATH||undefined},viewport:{width:1360,height:850},trace:'retain-on-failure'},reporter:'line'})
