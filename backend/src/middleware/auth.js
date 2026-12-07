const jwt = require('jsonwebtoken');

// Wazuh agent IDs are zero-padded numbers ("001"); Gophish campaign IDs are integers.
const AGENT_ID_PATTERN = /^\d{3,6}$/;

function verifyJwt(token, jwtConfig) {
  // Pin the algorithm and issuer: a token signed with another algorithm
  // (including "none") or by another issuer is rejected.
  return jwt.verify(token, jwtConfig.secret, {
    algorithms: ['HS256'],
    issuer: jwtConfig.issuer,
  });
}

// Builds the tenant (customer) context from verified claims. Every data
// access downstream is filtered with these lists, never with client input.
function tenantFromClaims(claims) {
  const { client_id: clientId, agentIds, campaignIds = [] } = claims;
  if (typeof clientId !== 'string' || !clientId) return null;
  if (!Array.isArray(agentIds) || agentIds.length === 0) return null;
  if (!agentIds.every((id) => typeof id === 'string' && AGENT_ID_PATTERN.test(id))) return null;
  if (!Array.isArray(campaignIds) || !campaignIds.every(Number.isInteger)) return null;
  return { clientId, agentIds, campaignIds };
}

function authenticate(jwtConfig) {
  return (req, res, next) => {
    const [scheme, token] = (req.headers.authorization || '').split(' ');
    if (scheme !== 'Bearer' || !token) {
      return res.status(401).json({ error: 'Missing or malformed bearer token' });
    }

    let claims;
    try {
      claims = verifyJwt(token, jwtConfig);
    } catch {
      return res.status(401).json({ error: 'Invalid or expired token' });
    }

    const tenant = tenantFromClaims(claims);
    if (!tenant) {
      return res.status(403).json({ error: 'Token does not carry a valid tenant scope' });
    }
    req.tenant = tenant;
    next();
  };
}

module.exports = { authenticate, verifyJwt, tenantFromClaims };
