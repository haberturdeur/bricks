#include <jac/machine/machine.h>
#include <jac/machine/functionFactory.h>
#include <iostream>
#include <optional>

void check(bool condition) {
    if (!condition)
        throw std::runtime_error("check failed");
}

template <class F> void throws(F&& f) {
    bool caught = false;
    try {
        f();
    } catch (const jac::Exception&) {
        caught = true;
    }

    check(caught);
}

int main() {
    jac::MachineBase machine;
    machine.setMemoryLimit(128 * 1024);
    machine.initialize();
    auto ctx = machine.context();
    check(machine.eval("1 + 2").to<int>() == 3);
    auto object = jac::Object::create(ctx);
    object.set("answer", 42);
    object.set("text", std::string("a\0b", 3));
    check(object.get<std::string>("text").size() == 3);
    auto copy = object;
    auto array = jac::Array::create(ctx);
    array.set(0u, object);
    throws([&] { array.set(2u, 0); }); // Dense arrays only.
    throws([&] { machine.eval("var bad = ;"); });
    throws([&] { jac::Value::fromJSON(ctx, "{bad}"); });
    throws([&] { machine.eval("1", "module", jac::EvalFlags::Module); });
    jac::FunctionFactory ff(ctx);
    std::optional<jac::Function> saved;
    machine.newModule("test", [&](jac::Module& module) {
        module.addExport("add", ff.newFunction([](int a, int b) { return a + b; }));
        module.addExport("save", ff.newFunction([&](jac::Function f) { saved = std::move(f); }));
        module.addExport("fail", ff.newFunction([] { throw std::runtime_error("native failure"); }));
        module.addExport("collect", ff.newFunction([&](jac::Object arg, std::string) {
            JS_GC(ctx);
            return arg.get<int>("answer");
        }));
    });
    check(machine.eval("__mjaculusModules.test.add(20, 22)").to<int>() == 42);
    check(machine.eval("__mjaculusModules.test.collect({answer: 42}, 'allocate')").to<int>() == 42);
    check(machine.eval("try { __mjaculusModules.test.fail(); } catch(e) { String(e).indexOf('native failure') >= 0; }")
              .to<bool>());
    auto difference = machine.eval("(function(a, b) { return a - b; })").to<jac::Function>();
    check(difference.call<int>(50, 8) == 42);
    auto receiver = machine.eval("({n: 40, sum: function(a, b) { return this.n + a - b; }})").to<jac::Object>();
    check(receiver.invoke<int>("sum", 5, 3) == 42);
    machine.eval("__mjaculusModules.test.save(function(n) { return n + 1; });");
    // Force compacting collections while C++ retains objects, functions and copies.
    for (int i = 0; i < 1000; ++i) {
        machine.eval("var junk = []; for (var i = 0; i < 30; i++) junk.push({text: 'allocation ' + i});");
        JS_GC(ctx);
        check(copy.get<int>("answer") == 42);
        check(array.get<jac::Object>(0u).get<int>("answer") == 42);
        check(saved->call<int>(41) == 42);
    }

    jac::MachineBase other;
    other.initialize();
    throws([&] { other.context().getGlobalObject().set("foreign", object); });
    machine.setWatchdogTimeout(std::chrono::milliseconds(5));
    machine.setWatchdogHandler([] { return true; });
    throws([&] { machine.eval("while (true) {}"); });
    machine.resetWatchdog();
    check(machine.eval("6 * 7").to<int>() == 42);
    machine.setWatchdogTimeout(std::chrono::milliseconds(0));
    throws([&] {
        machine.eval("var huge = []; while (true) huge.push('xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' + huge.length);");
    });
    ctx.getGlobalObject().set("huge", jac::Value::undefined(ctx));
    JS_GC(ctx);
    machine.resetWatchdog();
    check(machine.eval("6 * 7").to<int>() == 42);
    // Roots keep the context alive beyond the machine, without dangling pointers.
    std::optional<jac::Object> survivor;
    {
        jac::MachineBase temporary;
        temporary.initialize();
        survivor = jac::Object::create(temporary.context());
        survivor->set("x", 7);
    }

    check(survivor->get<int>("x") == 7);
    std::cout << "mJaculus GC, callbacks, exceptions, isolation and watchdog tests passed\n";
}
