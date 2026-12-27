const port = process.env.VOC_E2E_PORT ?? '18174'
if(!/^[1-9][0-9]{3,4}$/.test(port) || Number(port)>65535) throw new Error('Invalid local test port')
export const origin = 'http://127.0.0.1:'+port
