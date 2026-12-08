const app = require('../server');

const routes = new Map([
  ['home', '/'],
  ['health', '/health/browser'],
  ['analyze', '/analyze'],
]);

module.exports = (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const route = routes.get(url.searchParams.get('__agent_route'));
  if (!route) return res.status(404).json({ error: 'Unknown route.' });
  req.url = route;
  return app(req, res);
};
