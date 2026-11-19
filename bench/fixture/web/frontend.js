const { execSync } = require("child_process");

function run(cmd) {
  execSync("ls " + cmd);
}

function render(input) {
  document.getElementById("out").innerHTML = input;
}

function evalExpr(expr) {
  return eval(expr);
}

process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

console.log("debug boot");
