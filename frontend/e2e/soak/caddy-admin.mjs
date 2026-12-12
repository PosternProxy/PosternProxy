import { createServer } from 'node:http'

export function createCaddyAdmin() {
  let accepted = {}
  let reject = false
  const seen = new Set()
  async function handle(request, response) {
    response.setHeader('Content-Type', 'application/json')
    if (request.method === 'POST' && request.url === '/load') {
      const chunks = []
      let size = 0
      for await (const chunk of request) {
        size += chunk.length
        if (size > 4 * 1024 * 1024) throw new Error('Fixture config exceeds size limit')
        chunks.push(chunk)
      }
      const config = JSON.parse(Buffer.concat(chunks).toString())
      if (!config || typeof config !== 'object' || !config.apps) throw new Error('Invalid fixture configuration')
      // A regex match can be a slice that keeps the whole configuration alive;
      // store an independent copy so a long soak does not retain every config.
      for (const [domain] of JSON.stringify(config).matchAll(/[\w.-]+\.soak\.test/g)) {
        if (!seen.has(domain)) seen.add(Buffer.from(domain).toString())
      }
      if (reject) {
        reject = false
        response.writeHead(400).end('{"error":"Synthetic configuration rejection"}')
      } else {
        accepted = config
        response.end('{}')
      }
    } else if (request.method === 'GET' && request.url === '/config/') {
      response.end(JSON.stringify(accepted))
    } else if (request.method === 'GET' && request.url === '/reverse_proxy/upstreams') {
      response.end('[]')
    } else {
      request.resume()
      response.writeHead(404).end('{}')
    }
  }
  const server = createServer((request, response) => {
    void handle(request, response).catch(() => {
      response.writeHead(400).end('{"error":"Invalid synthetic configuration"}')
    })
  })
  return { server, acceptedConfig: () => structuredClone(accepted), rejectNext: () => { reject = true },
    receivedDomains: () => [...seen] }
}
