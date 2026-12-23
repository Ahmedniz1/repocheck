const http = require('http');
const todos = [];
http.createServer((req, res) => {
  res.setHeader('Content-Type', 'application/json');
  res.end(JSON.stringify(todos));
}).listen(3000, () => console.log('listening on http://localhost:3000'));
