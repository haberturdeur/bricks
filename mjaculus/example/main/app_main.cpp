#include <jac/machine/functionFactory.h>
#include <jac/machine/machine.h>

#include <cstdio>

extern "C" void app_main() {
    try {
        jac::MachineBase machine;
        machine.initialize();
        machine.setWatchdogTimeout(std::chrono::milliseconds(100));

        jac::FunctionFactory functions(machine.context());
        machine.newModule("example", [&](jac::Module& module) {
            module.addExport("add", functions.newFunction([](int a, int b) { return a + b; }));
        });

        machine.resetWatchdog();
        auto result = machine.eval("__mjaculusModules.example.add(20, 22)").to<int>();
        std::printf("mJaculus native callback result: %d\n", result);
    } catch (const std::exception& error) {
        std::printf("mJaculus example failed: %s\n", error.what());
    }
}
