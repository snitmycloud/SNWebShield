// Preload for the local OWASP Juice Shop used by `python -m app.cli.zap_study` (development only).
// Juice Shop is deliberately vulnerable and listens on every network interface by default. This makes it listen on 127.0.0.1 only:
//     node --require <repo>/backend/tools/juice_loopback.cjs build/app
'use strict'
const net = require('node:net')

const listen = net.Server.prototype.listen
net.Server.prototype.listen = function (...args) {
  if (args[0] !== null && typeof args[0] === 'object') {
    args[0] = { ...args[0], host: '127.0.0.1' }
  } else if (typeof args[0] === 'number' || /^\d+$/.test(String(args[0]))) {
    if (typeof args[1] === 'string') args[1] = '127.0.0.1'
    else args.splice(1, 0, '127.0.0.1')
  }
  return listen.apply(this, args)
}
