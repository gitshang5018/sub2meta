// <define:__ROUTES__>
var define_ROUTES_default = {
  version: 1,
  include: ["/convert", "/parse", "/health"],
  exclude: []
};

// C:/Users/shsan/AppData/Roaming/npm/node_modules/wrangler/templates/pages-dev-pipeline.ts
import worker from "e:\\Trae\\sub2meta\\.wrangler\\tmp\\pages-DroOk9\\functionsWorker-0.3820367741455204.mjs";
import { isRoutingRuleMatch } from "C:\\Users\\shsan\\AppData\\Roaming\\npm\\node_modules\\wrangler\\templates\\pages-dev-util.ts";
export * from "e:\\Trae\\sub2meta\\.wrangler\\tmp\\pages-DroOk9\\functionsWorker-0.3820367741455204.mjs";
var routes = define_ROUTES_default;
var pages_dev_pipeline_default = {
  fetch(request, env, context) {
    const { pathname } = new URL(request.url);
    for (const exclude of routes.exclude) {
      if (isRoutingRuleMatch(pathname, exclude)) {
        return env.ASSETS.fetch(request);
      }
    }
    for (const include of routes.include) {
      if (isRoutingRuleMatch(pathname, include)) {
        const workerAsHandler = worker;
        if (workerAsHandler.fetch === void 0) {
          throw new TypeError("Entry point missing `fetch` handler");
        }
        return workerAsHandler.fetch(request, env, context);
      }
    }
    return env.ASSETS.fetch(request);
  }
};
export {
  pages_dev_pipeline_default as default
};
//# sourceMappingURL=q0fp2x6nvuf.js.map
