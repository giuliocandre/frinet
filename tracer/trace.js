var c_src;
var js_src;
var traceConfig = null;

var flushs = new Map();
var activeTrace = null;
var exceptionHandlerInstalled = false;

function sendSrc(args) {
        if (args["is_c"]) c_src = args["src"];
        else js_src = args["src"];
}

function configure(args) {
        traceConfig = args;
}

function normalizeModuleRange(mod) {
        return {
                name: mod.name,
                start: mod.base,
                end: mod.base.add(mod.size),
                size: mod.size,
        };
}

function resolveInstrumentedModule(tracedModule, exclude) {
        var tracedRange = tracedModule == '*' ? {
                name: tracedModule,
                start: ptr(0),
                end: ptr("0xffffffffffffffff"),
        } : null;
        var modules = Process.enumerateModules();

        modules.forEach(mod => {
                if (tracedModule == '*') {
                        send({ id: "module", name: mod.name, start: mod.base, end: mod.base.add(mod.size) });
                } else if (mod.name === tracedModule && tracedRange === null) {
                        tracedRange = normalizeModuleRange(mod);
                } else if (exclude && mod.name !== tracedModule) {
                        console.log(`Excluding '${mod.name}'.`);
                        Stalker.exclude({
                                base: mod.base,
                                size: mod.size,
                        });
                }
        });

        if (tracedRange === null) {
                console.error("Unable to find module. Module list :");
                modules.forEach(mod => { console.log(mod.name); });
                return null;
        }

        return tracedRange;
}

function createFilter(tracedRange) {
        if (tracedRange.name === '*') {
                return new NativeCallback(addr => 0, 'int', ['size_t']);
        }

        return new NativeCallback(addr => {
                return ((addr >= tracedRange.start) && (addr < tracedRange.end)) ? 0 : 1;
        }, 'int', ['size_t']);
}

function buildFastSource(args, tracedBase) {
        var source = c_src;

        if (args.trace_addr !== undefined && args.trace_addr !== null) {
                source = "#define TRACE_ADDR " + tracedBase.add(args.trace_addr) + "LL\n" + source;
        }

        return source;
}

function buildTracer(threadId, tracedRange, args) {
        if (args.slow) {
                var slowMode = eval(js_src)(tracedRange.start, tracedRange.end, Process.arch, 0, args["swap_rw"]);
                return {
                        flush: () => slowMode.flush(),
                        transform: iterator => slowMode.transform(iterator),
                };
        }

        var filterFunc = createFilter(tracedRange);
        var cmod = new CModule(buildFastSource(args, tracedRange.start), {
                state: Memory.alloc(Process.pointerSize),
                filter: filterFunc,
                exclude: new NativeCallback(() => {
                        return args.exclude ? 1 : 0;
                }, 'bool', []),
                needmem: new NativeCallback(() => {
                        return args.needmem ? 1 : 0;
                }, 'bool', []),
                swap_rw: new NativeCallback(() => {
                        return args["swap_rw"];
                }, 'char', []),
                send: new NativeCallback(ptrValue => {
                        var cstr = ptrValue.readCString();
                        send({
                                id: "trace",
                                tid: threadId,
                                data: cstr,
                        });
                }, 'void', ['pointer']),
                send_end: new NativeCallback(() => {
                        stop();
                        Stalker.garbageCollect();
                }, 'void', []),
        });

        return {
                flush: new NativeFunction(cmod.flush, 'void', []),
                transform: cmod.transform,
                cmod: cmod,
        };
}

function installExceptionHandler() {
        if (exceptionHandlerInstalled) {
                return;
        }

        Process.setExceptionHandler(function(details) {
                console.log("Got exception : flushing Stalker");
                Stalker.flush();
                flushs.forEach(flush => {
                        try {
                                flush();
                        } catch (e) {
                                console.log("flush failed: " + e);
                        }
                });
                return false;
        });

        exceptionHandlerInstalled = true;
}

function startTrace(threadId, libraryName, memoryRanges) {
        if (activeTrace !== null) {
                console.error("Tracing is already active.");
                return 1;
        }

        if (traceConfig === null) {
                console.error("Tracer configuration is missing.");
                return 1;
        }

        var args = traceConfig;
        var tracedModule = libraryName || args.traced_module || args.module;
        var tracedRange = resolveInstrumentedModule(tracedModule, args.exclude);
        if (tracedRange === null) {
                return 1;
        }

        if (tracedRange.name !== '*') {
                send({ id: "slide", slide: tracedRange.start });
        }

        installExceptionHandler();

        var tracer = buildTracer(threadId, tracedRange, args);
        flushs.set(threadId, tracer.flush);
        activeTrace = {
                tid: threadId,
                flush: tracer.flush,
                cmod: tracer.cmod || null,
        };

        Stalker.follow(threadId, { transform: tracer.transform });
        return 0;
}

function start() {
        if (traceConfig === null) {
                console.error("Tracer configuration is missing.");
                return 1;
        }

        var module = Process.getModuleByName(traceConfig.module);
        var entrypoint = typeof traceConfig.entrypoint === "number"
                ? module.base.add(traceConfig.entrypoint)
                : module.getExportByName(traceConfig.entrypoint);

        Interceptor.attach(entrypoint, {
                onEnter() {
                        console.log("Start tracing ", this.threadId);
                        Interceptor.detachAll();
                        try {
                                startTrace(this.threadId); // other arguments are figured out from traceConfig       
                        } catch (e) {
                                console.error("Failed to start tracing: " + e);
                                throw e;
                        }
                }                
        });
        return 0;
}

function stop() {
        if (activeTrace === null) {
                return 0;
        }

        var tid = activeTrace.tid;
        var flush = activeTrace.flush;
        flushs.delete(tid);

        Stalker.unfollow(tid);
        Stalker.flush();
        flush();
        activeTrace = null;
        return 0;
}

function arch() {
        return Process.arch;
}

rpc.exports = {
        sendSrc: sendSrc,
        configure: configure,
        start: start,
        stop: stop,
        end: stop,
        arch: arch,
};
