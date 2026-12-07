const { Server } = require('socket.io');
const { verifyJwt, tenantFromClaims } = require('./middleware/auth');

// WebSocket clients authenticate with the same JWT as the REST API and join a
// room per tenant, so pushed events never reach another customer.
function attachRealtime(httpServer, config) {
  const io = new Server(httpServer, { cors: { origin: config.frontendOrigins } });

  io.use((socket, next) => {
    try {
      const tenant = tenantFromClaims(verifyJwt(socket.handshake.auth?.token, config.jwt));
      if (!tenant) return next(new Error('unauthorized'));
      socket.data.tenant = tenant;
      socket.join(`tenant:${tenant.clientId}`);
      next();
    } catch {
      next(new Error('unauthorized'));
    }
  });

  return io;
}

module.exports = { attachRealtime };
