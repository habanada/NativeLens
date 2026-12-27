#include "loadimage.hh"
#include "sleigh.hh"
#include "emulate.hh"
#include <array>
#include <iomanip>
#include <iostream>
#include <map>
#include <limits>
#include <sstream>
#include <stdexcept>

using namespace ghidra;

class FixtureImage final : public LoadImage {
    std::map<uintb, uint1> bytes;
public:
    FixtureImage() : LoadImage("fixture") {}
    void add(uintb ip, const std::vector<uint1>& data) {
        for (size_t i = 0; i < data.size(); ++i) {
            auto r = bytes.emplace(ip + i, data[i]);
            if (!r.second && r.first->second != data[i]) throw std::runtime_error("overlapping fixture encodings");
        }
    }
    void loadFill(uint1* out, int4 count, const Address& address) override {
        for (int4 i = 0; i < count; ++i) {
            auto it = bytes.find(address.getOffset() + i);
            out[i] = it == bytes.end() ? 0x90 : it->second;
        }
    }
    std::string getArchType() const override { return "fixture"; }
    void adjustVma(long) override { throw std::runtime_error("fixture VMA is fixed"); }
};

class CountPcode final : public PcodeEmit {
public:
    int count = 0;
    bool dumpRaw = false;
    bool wide = false;
    void dump(const Address&, OpCode op, VarnodeData* out, VarnodeData* inputs, int4 n) override {
        ++count;
        if (out && out->size > 8) wide = true;
        for (int i = 0; i < n; ++i) if (inputs[i].size > 8) wide = true;
        if (!dumpRaw) return;
        auto print = [](const VarnodeData& v) { std::cout << v.space->getName() << ':' << std::hex << v.offset << ':' << std::dec << v.size; };
        std::cout << get_opname(op) << '\t';
        if (out) print(*out); else std::cout << '-';
        for (int i = 0; i < n; ++i) { std::cout << '\t'; print(inputs[i]); }
        std::cout << '\n';
    }
};

class FixtureBank final : public MemoryBank {
    uintb base;
    std::vector<uint1> data;
    size_t index(uintb addr) const {
        if (addr < base || data.size() < 8 || addr - base > data.size() - 8) throw std::runtime_error("reference memory outside fixture");
        return size_t(addr - base);
    }
protected:
    uintb find(uintb addr) const override { return constructValue(data.data() + index(addr), 8, false); }
    void insert(uintb addr, uintb value) override { deconstructValue(data.data() + index(addr), value, 8, false); }
public:
    FixtureBank(AddrSpace* space, uintb addr, const std::vector<uint1>& bytes) : MemoryBank(space, 8, 4096), base(addr), data(bytes) {
        if ((base & 7) || (data.size() & 7) || (!data.empty() && base > std::numeric_limits<uintb>::max() - (data.size() - 1))) throw std::runtime_error("reference fixture memory alignment/range");
    }
    const std::vector<uint1>& result() const { return data; }
};

static uintb hex(const std::string& s) {
    size_t n = 0;
    auto v = std::stoull(s, &n, 16);
    if (n != s.size()) throw std::runtime_error("invalid hex");
    return v;
}

static std::vector<uint1> bytes(const std::string& s, size_t limit) {
    if (s.size() % 2 || s.size() / 2 > limit) throw std::runtime_error("invalid byte count");
    std::vector<uint1> v;
    for (size_t i = 0; i < s.size(); i += 2) v.push_back(static_cast<uint1>(hex(s.substr(i, 2))));
    return v;
}

static const std::array<std::string, 16> regs64 = {"RAX","RCX","RDX","RBX","RSP","RBP","RSI","RDI","R8","R9","R10","R11","R12","R13","R14","R15"};
static const std::array<std::string, 8> regs32 = {"EAX","ECX","EDX","EBX","ESP","EBP","ESI","EDI"};
static const std::array<std::string, 5> flags = {"CF","ZF","SF","OF","PF"};
static const std::array<int, 5> flagBits = {0,6,7,11,2};

static void run(Sleigh& trans, FixtureImage& image, int width, const std::string& line, bool dump) {
    std::vector<std::string> f;
    std::istringstream input(line);
    std::string field;
    while (std::getline(input, field, '\t')) f.push_back(field);
    if (f.size() != 21) throw std::runtime_error("expected 21 fields");
    auto ip = hex(f[0]); auto code = bytes(f[1], 15); auto flag = hex(f[2]); auto base = hex(f[3]); auto mem = bytes(f[4], 4096);
    if (code.empty() || ip > std::numeric_limits<uintb>::max() - code.size()) throw std::runtime_error("invalid instruction range");
    image.add(ip, code);
    auto ram = trans.getDefaultCodeSpace();
    Address addr(ram, ip);
    CountPcode raw; raw.dumpRaw = dump;
    auto size = trans.oneInstruction(raw, addr);
    if (size != int(code.size())) throw std::runtime_error("SLEIGH instruction size differs from fixture");
    if (dump) { std::cout << "end\t" << raw.count << '\n'; return; }
    if (raw.wide) { std::cout << "unsupported-width\t" << raw.count << '\n'; return; }
    FixtureBank data(ram, base, mem);
    MemoryHashOverlay registers(trans.getSpaceByName("register"), 8, 4096, 4096, nullptr);
    MemoryHashOverlay unique(trans.getUniqueSpace(), 8, 4096, 4096, nullptr);
    MemoryState state(&trans);
    state.setMemoryBank(&data); state.setMemoryBank(&registers); state.setMemoryBank(&unique);
    for (int i = 0; i < width / 4; ++i) state.setValue(width == 64 ? regs64[i] : regs32[i], hex(f[5+i]));
    for (size_t i = 0; i < flags.size(); ++i) state.setValue(flags[i], (flag >> flagBits[i]) & 1);
    BreakTableCallBack breaks(&trans);
    EmulatePcodeCache cpu(&trans, &state, &breaks);
    cpu.setExecuteAddress(addr);
    unsigned steps = 0;
    do {
        if (++steps > 2048) throw std::runtime_error("P-code step limit");
        cpu.executeCurrentOp();
    } while (!cpu.isInstructionStart());
    uintb resultFlags = 0;
    for (size_t i = 0; i < flags.size(); ++i) resultFlags |= (state.getValue(flags[i]) & 1) << flagBits[i];
    std::cout << "ok\t" << std::hex << cpu.getExecuteAddress().getOffset() << '\t' << resultFlags;
    for (int i = 0; i < 16; ++i) std::cout << '\t' << (i < width / 4 ? state.getValue(width == 64 ? regs64[i] : regs32[i]) : 0);
    mem = data.result();
    std::cout << '\t';
    for (auto v : mem) std::cout << std::setw(2) << std::setfill('0') << unsigned(v);
    std::cout << '\t' << std::dec << raw.count << '\n';
}

int main(int argc, char** argv) {
    if (argc < 3 || argc > 4) return 2;
    int width = std::stoi(argv[2]);
    if (width != 32 && width != 64) return 2;
    AttributeId::initialize(); ElementId::initialize();
    FixtureImage image; ContextInternal context; Sleigh trans(&image, &context);
    DocumentStorage store;
    std::istringstream doc("<sleigh>" + std::string(argv[1]) + "</sleigh>");
    store.registerTag(store.parseDocument(doc)->getRoot()); trans.initialize(store);
    context.setVariableDefault("addrsize", width == 64 ? 2 : 1);
    context.setVariableDefault("opsize", 1);
    if (width == 64) { context.setVariableDefault("longMode", 1); context.setVariableDefault("rexprefix", 0); }
    std::string line;
    while (std::getline(std::cin, line)) {
        try { run(trans, image, width, line, argc == 4 && std::string(argv[3]) == "--dump"); }
        catch (const LowlevelError& e) { std::cout << "error\t" << e.explain << '\n'; }
        catch (const std::exception& e) { std::cout << "error\t" << e.what() << '\n'; }
        std::cout << std::flush;
    }
}
