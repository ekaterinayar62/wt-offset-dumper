#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <TlHelp32.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#include <io.h>

namespace fs=std::filesystem;
using Bytes=std::vector<uint8_t>;
enum class Kind { Rip, Member, Reflection, Reference };
struct Rule {
    const char* name;
    const char* pattern;
    Kind kind;
    uint16_t operand, width, next;
    uint64_t reference;
    const char* expected;
    uint16_t member, member_size;
};
#include "pattern_bank.hpp"

std::string hex(uint64_t n) { std::ostringstream s;s<<"0x"<<std::hex<<std::uppercase<<n;return s.str(); }
std::string utf8(std::wstring_view value) {
    if(value.empty())return {};
    const int n=WideCharToMultiByte(CP_UTF8,0,value.data(),static_cast<int>(value.size()),nullptr,0,nullptr,nullptr);
    if(!n)throw std::runtime_error("UTF-8 conversion failed");
    std::string out(n,'\0');WideCharToMultiByte(CP_UTF8,0,value.data(),static_cast<int>(value.size()),out.data(),n,nullptr,nullptr);return out;
}
std::string quote(std::string_view value) {
    std::string out="\"";constexpr char digits[]="0123456789abcdef";
    for(unsigned char c:value){
        if(c=='"'||c=='\\'){out+='\\';out+=static_cast<char>(c);}
        else if(c<32){out+="\\u00";out+=digits[c>>4];out+=digits[c&15];}
        else out+=static_cast<char>(c);
    }
    return out+'"';
}
constexpr std::wstring_view kBanner=LR"(██╗  ██╗ █████╗ ████████╗██╗   ██╗    ██████╗  ██████╗
 ██║ ██╔╝██╔══██╗╚══██╔══╝╚██╗ ██╔╝   ██╔════╝ ██╔════╝
 █████╔╝ ███████║   ██║    ╚████╔╝    ██║  ███╗██║  ███╗
 ██╔═██╗ ██╔══██║   ██║     ╚██╔╝     ██║   ██║██║   ██║
 ██║  ██╗██║  ██║   ██║      ██║      ╚██████╔╝╚██████╔╝
 ╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝      ╚═╝       ╚═════╝  ╚═════╝
                        KATY.GG

 ██████╗ ██╗   ██╗███╗   ███╗██████╗ ███████╗██████╗
 ██╔══██╗██║   ██║████╗ ████║██╔══██╗██╔════╝██╔══██╗
 ██║  ██║██║   ██║██╔████╔██║██████╔╝█████╗  ██████╔╝
 ██║  ██║██║   ██║██║╚██╔╝██║██╔═══╝ ██╔══╝  ██╔══██╗
 ██████╔╝╚██████╔╝██║ ╚═╝ ██║██║     ███████╗██║  ██║
 ╚═════╝  ╚═════╝ ╚═╝     ╚═╝╚═╝     ╚══════╝╚═╝  ╚═╝

)";
void print_banner() {
    const auto banner=kBanner;
    constexpr WORD pink=FOREGROUND_RED|FOREGROUND_BLUE|FOREGROUND_INTENSITY;
    constexpr WORD cyan=FOREGROUND_GREEN|FOREGROUND_BLUE|FOREGROUND_INTENSITY;
    constexpr WORD blue=FOREGROUND_BLUE|FOREGROUND_INTENSITY;
    constexpr WORD white=FOREGROUND_RED|FOREGROUND_GREEN|FOREGROUND_BLUE|FOREGROUND_INTENSITY;
    constexpr std::array<WORD,15> colors{pink,pink,pink,blue,cyan,cyan,white,white,cyan,cyan,blue,blue,pink,pink,white};
    const HANDLE output=GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO original{};
    const bool console=GetConsoleScreenBufferInfo(output,&original)!=FALSE;
    size_t start{},row{};
    while(start<banner.size()) {
        const auto newline=banner.find(L'\n',start);
        const auto end=newline==banner.npos?banner.size():newline+1;
        const auto line=banner.substr(start,end-start);
        if(console) {
            const WORD foreground=colors[std::min(row,colors.size()-1)];
            SetConsoleTextAttribute(output,static_cast<WORD>((original.wAttributes&0xFFF0)|foreground));
            DWORD written{};
            WriteConsoleW(output,line.data(),static_cast<DWORD>(line.size()),&written,nullptr);
        }else std::cout<<utf8(line);
        start=end;++row;
    }
    if(console)SetConsoleTextAttribute(output,original.wAttributes);
}
void write_json_branding(std::ostream& out) {
    out<<"{\n  \"branding\": {\n    \"name\": \"KATY.GG\",\n    \"art\": [\n";
    std::istringstream lines{utf8(kBanner)};std::string line;bool first=true;
    while(std::getline(lines,line)) {
        if(!first)out<<",\n";first=false;
        out<<"      "<<quote(line);
    }
    out<<"\n    ]\n  },\n";
}
bool contains_range(size_t total,size_t offset,size_t length) {return offset<=total&&length<=total-offset;}
template<class T> T get(std::span<const uint8_t> bytes,size_t offset) {
    if(!contains_range(bytes.size(),offset,sizeof(T)))throw std::runtime_error("Truncated binary data");
    T value{};std::memcpy(&value,bytes.data()+offset,sizeof(T));return value;
}
int64_t signed_field(std::span<const uint8_t> bytes,size_t offset,size_t width) {
    if(width==1)return get<int8_t>(bytes,offset);
    if(width==2)return get<int16_t>(bytes,offset);
    if(width==4)return get<int32_t>(bytes,offset);
    throw std::runtime_error("Unsupported operand width");
}

class Handle {
    HANDLE value_{};
public:
    explicit Handle(HANDLE value):value_(value){}
    ~Handle(){if(valid())CloseHandle(value_);}
    Handle(const Handle&)=delete;Handle& operator=(const Handle&)=delete;
    bool valid()const{return value_&&value_!=INVALID_HANDLE_VALUE;}
    HANDLE get()const{return value_;}
};
struct Section {uint32_t rva{},virtual_size{},raw{},raw_size{},flags{};};
class PE {
    Bytes bytes_;
    std::vector<Section> sections_;
public:
    uint64_t image_base{};
    uint32_t image_size{},timestamp{};
    explicit PE(Bytes bytes):bytes_(std::move(bytes)){
        const auto dos=get<IMAGE_DOS_HEADER>(bytes_,0);
        if(dos.e_magic!=IMAGE_DOS_SIGNATURE||dos.e_lfanew<64)throw std::runtime_error("Not a PE executable");
        const auto nt=get<IMAGE_NT_HEADERS64>(bytes_,static_cast<size_t>(dos.e_lfanew));
        if(nt.Signature!=IMAGE_NT_SIGNATURE||nt.FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64||nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC)
            throw std::runtime_error("Expected a native Windows x64 PE");
        if(nt.FileHeader.SizeOfOptionalHeader<sizeof(IMAGE_OPTIONAL_HEADER64)||!nt.FileHeader.NumberOfSections||nt.FileHeader.NumberOfSections>96)
            throw std::runtime_error("Invalid PE header");
        image_base=nt.OptionalHeader.ImageBase;image_size=nt.OptionalHeader.SizeOfImage;timestamp=nt.FileHeader.TimeDateStamp;
        if(image_size<4096||image_size>1024u*1024u*1024u)throw std::runtime_error("Invalid PE image size");
        const size_t first=static_cast<size_t>(dos.e_lfanew)+sizeof(DWORD)+sizeof(IMAGE_FILE_HEADER)+nt.FileHeader.SizeOfOptionalHeader;
        for(size_t i=0;i<nt.FileHeader.NumberOfSections;++i){
            const auto s=get<IMAGE_SECTION_HEADER>(bytes_,first+i*sizeof(IMAGE_SECTION_HEADER));
            Section section{s.VirtualAddress,s.Misc.VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Characteristics};
            if(!contains_range(bytes_.size(),section.raw,section.raw_size)||
               static_cast<uint64_t>(section.rva)+std::max(section.virtual_size,section.raw_size)>image_size)
                throw std::runtime_error("PE section exceeds its file/image bounds");
            sections_.push_back(section);
        }
        auto sorted=sections_;std::sort(sorted.begin(),sorted.end(),[](auto a,auto b){return a.rva<b.rva;});
        for(size_t i=1;i<sorted.size();++i)
            if(static_cast<uint64_t>(sorted[i-1].rva)+std::max(sorted[i-1].virtual_size,sorted[i-1].raw_size)>sorted[i].rva)
                throw std::runtime_error("Overlapping PE virtual sections");
    }
    std::span<const uint8_t> bytes()const{return bytes_;}
    const std::vector<Section>& sections()const{return sections_;}
    std::optional<size_t> file_offset(uint64_t rva,size_t size=1)const{
        for(const auto& s:sections_)if(rva>=s.rva&&rva-s.rva<=s.raw_size&&size<=s.raw_size-(rva-s.rva))
            return s.raw+static_cast<size_t>(rva-s.rva);
        return std::nullopt;
    }
    bool data_address(uint64_t rva)const{
        for(const auto& s:sections_)if(rva>=s.rva&&rva-s.rva<std::max(s.virtual_size,s.raw_size))
            return (s.flags&IMAGE_SCN_MEM_READ)&&!(s.flags&IMAGE_SCN_MEM_EXECUTE);
        return false;
    }
    bool matches_string(uint64_t rva,std::string_view expected)const{
        const auto offset=file_offset(rva,expected.size()+1);
        return offset&&std::equal(expected.begin(),expected.end(),bytes_.begin()+*offset)&&bytes_[*offset+expected.size()]==0;
    }
};
Bytes read_file(const fs::path& path){
    std::ifstream file(path,std::ios::binary|std::ios::ate);
    if(!file)throw std::runtime_error("Cannot open input executable: "+utf8(path.wstring()));
    const auto size=file.tellg();if(size<64||size>512ll*1024*1024)throw std::runtime_error("Input size outside 64 bytes..512 MiB");
    Bytes bytes(static_cast<size_t>(size));file.seekg(0);file.read(reinterpret_cast<char*>(bytes.data()),size);
    if(!file)throw std::runtime_error("Failed to read the complete executable");return bytes;
}
std::string sha256(std::span<const uint8_t> bytes){
    struct Crypto {
        BCRYPT_ALG_HANDLE algorithm{};BCRYPT_HASH_HANDLE hash{};
        Bytes object;
        ~Crypto(){if(hash)BCryptDestroyHash(hash);if(algorithm)BCryptCloseAlgorithmProvider(algorithm,0);}
    } c;
    const auto check=[](NTSTATUS result){if(result<0)throw std::runtime_error("Windows SHA-256 failed");};
    check(BCryptOpenAlgorithmProvider(&c.algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0));
    DWORD length{},received{};check(BCryptGetProperty(c.algorithm,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&length),sizeof(length),&received,0));
    c.object.resize(length);check(BCryptCreateHash(c.algorithm,&c.hash,c.object.data(),length,nullptr,0,0));
    check(BCryptHashData(c.hash,const_cast<PUCHAR>(bytes.data()),static_cast<ULONG>(bytes.size()),0));
    std::array<uint8_t,32> digest{};check(BCryptFinishHash(c.hash,digest.data(),static_cast<ULONG>(digest.size()),0));
    std::ostringstream out;for(auto b:digest)out<<std::hex<<std::setw(2)<<std::setfill('0')<<static_cast<unsigned>(b);return out.str();
}

class Pattern {
    Bytes bytes_,mask_,anchor_;
    size_t anchor_offset_{};
public:
    explicit Pattern(std::string_view text){
        std::istringstream in{std::string(text)};std::string token;
        while(in>>token){
            if(token=="??"){bytes_.push_back(0);mask_.push_back(0);continue;}
            unsigned value{};const auto result=std::from_chars(token.data(),token.data()+token.size(),value,16);
            if(token.size()!=2||result.ec!=std::errc{}||result.ptr!=token.data()+token.size()||value>255)throw std::runtime_error("Invalid embedded pattern token");
            bytes_.push_back(static_cast<uint8_t>(value));mask_.push_back(1);
        }
        for(size_t begin=0;begin<bytes_.size();){
            if(!mask_[begin]){++begin;continue;}
            size_t end=begin;while(end<bytes_.size()&&mask_[end])++end;
            if(end-begin>anchor_.size()){anchor_offset_=begin;anchor_.assign(bytes_.begin()+begin,bytes_.begin()+end);}begin=end;
        }
        if(anchor_.empty()||bytes_.size()>1024)throw std::runtime_error("Empty, all-wildcard or oversized pattern");
    }
    std::vector<size_t> find(std::span<const uint8_t> data)const{
        std::vector<size_t> matches;
        const auto searcher=std::boyer_moore_horspool_searcher(anchor_.begin(),anchor_.end());
        auto it=data.begin();
        while(it!=data.end()){
            const auto hit=std::search(it,data.end(),searcher);if(hit==data.end())break;
            const size_t offset=static_cast<size_t>(hit-data.begin());
            if(offset>=anchor_offset_){
                const size_t start=offset-anchor_offset_;
                if(contains_range(data.size(),start,bytes_.size())){
                    bool equal=true;for(size_t n=0;n<bytes_.size();++n)if(mask_[n]&&data[start+n]!=bytes_[n]){equal=false;break;}
                    if(equal){matches.push_back(start);if(matches.size()>4096)throw std::runtime_error("Pattern match budget exceeded");}
                }
            }
            it=hit+1;
        }
        return matches;
    }
};
struct Candidate {uint64_t value{},instruction{},string_rva{};};
struct Result {
    Kind kind{};std::string status{"not_found"};std::optional<uint64_t> value;
    std::vector<Candidate> candidates;size_t raw_matches{};size_t rejected{};
    std::string live_status{"not_checked"};
};
bool resolved(const Result& r){return r.value.has_value();}
std::vector<Candidate> scan_rule(const PE& pe,const Rule& rule,size_t& raw_matches,size_t& rejected){
    Pattern pattern(rule.pattern);std::vector<Candidate> found;
    for(const auto& section:pe.sections()){
        if(!(section.flags&IMAGE_SCN_MEM_EXECUTE))continue;
        const auto bytes=pe.bytes().subspan(section.raw,section.raw_size);
        for(size_t offset:pattern.find(bytes)){
            ++raw_matches;const uint64_t instruction=static_cast<uint64_t>(section.rva)+offset;
            const auto part=bytes.subspan(offset);Candidate candidate;candidate.instruction=instruction;
            if(rule.kind==Kind::Member){
                const auto value=signed_field(part,rule.operand,rule.width);
                if(value<0||value>0x100000){++rejected;continue;}candidate.value=static_cast<uint64_t>(value);
            }else{
                const int64_t address=static_cast<int64_t>(instruction)+rule.next+signed_field(part,rule.operand,rule.width);
                if(address<0||static_cast<uint64_t>(address)>=pe.image_size||!pe.data_address(static_cast<uint64_t>(address))){++rejected;continue;}
                if(rule.kind==Kind::Reflection){
                    if(!pe.matches_string(static_cast<uint64_t>(address),rule.expected)){++rejected;continue;}
                    const auto member=signed_field(part,rule.member,rule.member_size);
                    if(member<8||member>0x100000){++rejected;continue;}
                    candidate.value=static_cast<uint64_t>(member)+24;candidate.string_rva=static_cast<uint64_t>(address);
                }else candidate.value=static_cast<uint64_t>(address);
            }
            found.push_back(candidate);
        }
    }
    return found;
}
using Results=std::map<std::string,Result,std::less<>>;
Results dump(const PE& pe,std::span<const Rule> rules,bool exact_reference,bool progress=true){
    Results results;size_t scanned{};
    for(const auto& rule:rules){
        auto& result=results[rule.name];result.kind=rule.kind;
        if(rule.kind==Kind::Reference){
            result.status=exact_reference?"exact_build_reference":"unsupported_layout";
            if(exact_reference)result.value=rule.reference;
            continue;
        }
        auto candidates=scan_rule(pe,rule,result.raw_matches,result.rejected);
        result.candidates.insert(result.candidates.end(),candidates.begin(),candidates.end());
        if(progress&&++scanned%50==0)std::cout<<"  scanned "<<scanned<<" pattern rules\n";
    }
    for(auto& [name,r]:results){
        (void)name;if(r.kind==Kind::Reference)continue;
        std::set<uint64_t> values;for(const auto& c:r.candidates)values.insert(c.value);
        if(values.size()==1){r.value=*values.begin();r.status=r.candidates.size()==1?"unique":"consensus";}
        else r.status=values.empty()?(r.raw_matches?"invalid_target":"not_found"):"ambiguous";
    }
    return results;
}

DWORD find_pid(){
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));if(!snapshot.valid())return 0;
    PROCESSENTRY32W entry{};entry.dwSize=sizeof(entry);
    if(Process32FirstW(snapshot.get(),&entry))do{if(_wcsicmp(entry.szExeFile,L"aces.exe")==0)return entry.th32ProcessID;}while(Process32NextW(snapshot.get(),&entry));
    return 0;
}
fs::path process_path(DWORD pid){
    Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid));
    std::array<wchar_t,32768> name{};DWORD length=static_cast<DWORD>(name.size());
    if(!process.valid()||!QueryFullProcessImageNameW(process.get(),0,name.data(),&length))return {};
    return fs::path(std::wstring(name.data(),length));
}
class Process {
    Handle handle_;
public:
    uintptr_t base{};DWORD pid{};
    explicit Process(DWORD id):handle_(OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,id)),pid(id){
        if(!handle_.valid())throw std::runtime_error("OpenProcess read-only failed (error "+std::to_string(GetLastError())+")");
        Handle modules(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,id));MODULEENTRY32W entry{};entry.dwSize=sizeof(entry);
        if(!modules.valid()||!Module32FirstW(modules.get(),&entry))throw std::runtime_error("Cannot enumerate the game module");
        base=reinterpret_cast<uintptr_t>(entry.modBaseAddr);
    }
    bool read(uintptr_t address,void* data,size_t size)const{
        SIZE_T got{};return address>=0x10000&&size<=1024*1024&&address<=UINTPTR_MAX-size&&
            ReadProcessMemory(handle_.get(),reinterpret_cast<const void*>(address),data,size,&got)&&got==size;
    }
    template<class T> std::optional<T> read(uintptr_t address)const{T value{};if(!read(address,&value,sizeof(value)))return {};return value;}
};
struct Check {std::string name,status,detail;};
struct Live {std::string status{"disabled"};DWORD pid{};uintptr_t base{};size_t reflection_matches{},reflection_mismatches{};std::vector<Check> checks;};
std::optional<uint64_t> lookup(const Results& results,std::string_view key){const auto it=results.find(key);return it==results.end()?std::nullopt:it->second.value;}
Live validate_live(DWORD pid,const PE& pe,Results& results){
    Live live;live.pid=pid;
    if(!pid){live.status="game_not_running";return live;}
    try{
        Process process(pid);live.base=process.base;
        const auto dos=process.read<IMAGE_DOS_HEADER>(process.base);
        if(!dos||dos->e_magic!=IMAGE_DOS_SIGNATURE||dos->e_lfanew<64||dos->e_lfanew>0x100000)throw std::runtime_error("Unreadable process PE header");
        const auto nt=process.read<IMAGE_NT_HEADERS64>(process.base+static_cast<uintptr_t>(dos->e_lfanew));
        if(!nt||nt->Signature!=IMAGE_NT_SIGNATURE||nt->FileHeader.TimeDateStamp!=pe.timestamp||nt->OptionalHeader.SizeOfImage!=pe.image_size){
            live.status="disk_process_build_mismatch";return live;
        }
        live.status="read_only";
        const auto root=[&](std::string_view name)->std::optional<uintptr_t>{
            const auto rva=lookup(results,name);if(!rva)return {};
            const auto pointer=process.read<uintptr_t>(process.base+*rva);
            const bool valid=pointer&&*pointer>=0x10000&&*pointer<0x7fffffffffff;
            live.checks.push_back({std::string(name),valid?"readable_pointer":"unavailable",pointer?hex(*pointer):"read_failed"});
            return valid?pointer:std::nullopt;
        };
        const auto game=root("Globals::cgame_offset"),player=root("Globals::localplayer_offset");
        auto owned=lookup(results,"Reflection::MPlayer::ownedUnitRef");
        if(!owned)owned=lookup(results,"Native::localplayer::localunit_offset");
        std::optional<uintptr_t> unit;
        if(player&&owned){unit=process.read<uintptr_t>(*player+*owned);if(unit)*unit&=~uintptr_t{1};if(!unit||*unit<0x10000)unit.reset();}
        const auto type_offset=lookup(results,"Native::unit::type_flags_offset");
        const auto flags=unit&&type_offset?process.read<uint32_t>(*unit+*type_offset):std::nullopt;
        for(auto& [name,r]:results){
            if(r.kind!=Kind::Reflection||!resolved(r))continue;
            std::optional<uintptr_t> object;
            if(name.starts_with("Reflection::MPlayer::"))object=player;
            else if(name.starts_with("Reflection::Unit::"))object=unit;
            else if(name.starts_with("Reflection::GroundUnit::")&&flags&&(*flags&0x18008)==0x18008)object=unit;
            else if(name.starts_with("Reflection::AircraftUnit::")&&flags&&(*flags&0x8001)==0x8001)object=unit;
            if(!object)continue;
            const auto pointer=process.read<uintptr_t>(*object+*r.value-24);
            if(!pointer){r.live_status="read_failed";continue;}
            const bool matches=std::any_of(r.candidates.begin(),r.candidates.end(),[&](const auto& c){return *pointer==process.base+c.string_rva;});
            r.live_status=matches?"name_pointer_match":"name_pointer_mismatch";
            if(matches)++live.reflection_matches;else ++live.reflection_mismatches;
        }
        if(game){
            const auto camera_offset=lookup(results,"Native::cgame::camera"),matrix_offset=lookup(results,"Native::camera::matrix");
            if(camera_offset&&matrix_offset){
                const auto camera=process.read<uintptr_t>(*game+*camera_offset);std::array<float,16> matrix{};
                const bool ok=camera&&process.read(*camera+*matrix_offset,matrix.data(),sizeof(matrix))&&
                    std::all_of(matrix.begin(),matrix.end(),[](float f){return std::isfinite(f);})&&
                    std::any_of(matrix.begin(),matrix.end(),[](float f){return f!=0;});
                live.checks.push_back({"Camera.view_projection",ok?"finite_nonzero_matrix":"unavailable","column-major candidate"});
            }
            for(int i=1;i<=3;++i){
                const auto count_offset=lookup(results,"Native::cgame::unitcount"+std::to_string(i));
                if(count_offset){const auto count=process.read<uint32_t>(*game+*count_offset);live.checks.push_back({"CGame.unitcount"+std::to_string(i),count&&*count<=4096?"bounded":"unavailable",count?std::to_string(*count):"read_failed"});}
            }
        }
        if(const auto targeting=lookup(results,"Globals::targeting_block_offset")){
            const auto valid=process.read<uint8_t>(process.base+*targeting);
            live.checks.push_back({"HUD.targeting_valid",valid&&*valid<=1?"boolean":"unavailable",valid?std::to_string(*valid):"read_failed"});
        }
        for(const auto* name:{"Globals::g_bullets_index","Globals::g_rockets_index","Globals::g_bombs_index"}){
            if(const auto rva=lookup(results,name)){const auto id=process.read<uint32_t>(process.base+*rva);live.checks.push_back({name,id?"read_query_id":"unavailable",id?hex(*id):"read_failed"});}
        }
    }catch(const std::exception& e){live.status="read_failed";live.checks.push_back({"process","error",e.what()});}
    return live;
}

std::string identifier(std::string value){for(char& c:value)if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'))c='_';if(value.empty()||(value[0]>='0'&&value[0]<='9'))value.insert(value.begin(),'_');return value;}
std::vector<std::string> parts(std::string_view value){std::vector<std::string> out;size_t start=0;while(true){const auto split=value.find("::",start);out.push_back(identifier(std::string(value.substr(start,split==value.npos?value.npos:split-start))));if(split==value.npos)break;start=split+2;}return out;}
std::string kind_name(Kind kind){switch(kind){case Kind::Rip:return "rva";case Kind::Member:return "native_member";case Kind::Reflection:return "reflected_payload_candidate";case Kind::Reference:return "reference_layout";}return "unknown";}
void export_files(const fs::path& directory,const fs::path& input,const PE& pe,const std::string& digest,const Results& results,const Live& live){
    if(fs::exists(directory)&&!fs::is_empty(directory))throw std::runtime_error("Output directory must be empty: "+utf8(directory.wstring()));
    fs::create_directories(directory);
    std::ofstream json(directory/"offsets.json"),csv(directory/"offsets.csv"),hpp(directory/"offsets.hpp"),report(directory/"report.txt"),live_file(directory/"live.json");
    if(!json||!csv||!hpp||!report||!live_file)throw std::runtime_error("Cannot create output files");
    size_t matched{},reference{},unresolved{};
    for(const auto& [name,r]:results){(void)name;if(!resolved(r))++unresolved;else if(r.kind==Kind::Reference)++reference;else ++matched;}
    const auto art=utf8(kBanner);
    write_json_branding(json);write_json_branding(live_file);
    std::istringstream art_lines{art};std::string art_line;
    while(std::getline(art_lines,art_line))hpp<<"// "<<art_line<<'\n';
    report<<art;
    json<<"  \"input\": "<<quote(utf8(input.wstring()))<<",\n  \"sha256\": "<<quote(digest)<<",\n  \"pe_timestamp\": "<<quote(hex(pe.timestamp))<<",\n  \"image_size\": "<<quote(hex(pe.image_size))<<",\n  \"reference_build_exact\": "<<(digest==kReferenceSha?"true":"false")<<",\n  \"pattern_resolved\": "<<matched<<",\n  \"exact_build_reference_fields\": "<<reference<<",\n  \"unresolved\": "<<unresolved<<",\n  \"results\": [\n";
    csv<<"name,kind,status,value,instruction_rvas,live_status\n";
    csv<<std::quoted(art)<<",branding,,,,\n";
    hpp<<"#pragma once\n#include <cstdint>\n// Generated from SHA256 "<<digest<<"\n// Unresolved values are omitted. Reflection payloads are metadata candidates, not C++ type guarantees.\n";
    hpp<<"namespace wt_dump { inline constexpr std::uint32_t pe_timestamp="<<hex(pe.timestamp)<<", image_size="<<hex(pe.image_size)<<"; }\n";
    bool first=true;
    for(const auto& [name,r]:results){
        if(!first)json<<",\n";first=false;
        json<<"    {\"name\":"<<quote(name)<<",\"kind\":"<<quote(kind_name(r.kind))<<",\"status\":"<<quote(r.status)<<",\"value\":"<<(r.value?quote(hex(*r.value)):"null")<<",\"live_status\":"<<quote(r.live_status)<<",\"evidence\":[";
        std::ostringstream witnesses;bool first_witness=true;
        for(const auto& c:r.candidates){
            if(!first_witness){json<<',';witnesses<<' ';}first_witness=false;
            json<<"{\"instruction_rva\":"<<quote(hex(c.instruction))<<",\"value\":"<<quote(hex(c.value))<<",\"string_rva\":"<<quote(hex(c.string_rva))<<"}";witnesses<<hex(c.instruction);
        }
        json<<"]}";
        csv<<std::quoted(name)<<','<<kind_name(r.kind)<<','<<r.status<<','<<(r.value?hex(*r.value):"")<<','<<std::quoted(witnesses.str())<<','<<r.live_status<<'\n';
        if(!r.value){hpp<<"// Unresolved: "<<name<<" ("<<r.status<<")\n";continue;}
        auto names=parts(name);const auto field=names.back();names.pop_back();
        hpp<<"namespace wt_dump";for(const auto& scope:names)hpp<<"::"<<scope;
        hpp<<" { // "<<r.status<<"\n";
        if(r.kind==Kind::Reflection)hpp<<"inline constexpr std::uint64_t "<<field<<"_Descriptor="<<hex(*r.value-32)<<", "<<field<<"_ValueCandidate="<<hex(*r.value)<<";\n";
        else hpp<<"inline constexpr std::uint64_t "<<field<<'='<<hex(*r.value)<<";\n";
        hpp<<"}\n";
    }
    json<<"\n  ]\n}\n";
    live_file<<"\"status\":"<<quote(live.status)<<",\"pid\":"<<live.pid<<",\"module_base\":"<<quote(hex(live.base))<<",\"reflection_name_matches\":"<<live.reflection_matches<<",\"reflection_name_mismatches\":"<<live.reflection_mismatches<<",\"checks\":[";
    first=true;for(const auto& c:live.checks){if(!first)live_file<<',';first=false;live_file<<"{\"name\":"<<quote(c.name)<<",\"status\":"<<quote(c.status)<<",\"detail\":"<<quote(c.detail)<<"}";}live_file<<"]}\n";
    report<<"War Thunder offset dump\nInput: "<<utf8(input.wstring())<<"\nSHA256: "<<digest<<"\nTimestamp: "<<hex(pe.timestamp)<<"\nSizeOfImage: "<<hex(pe.image_size)<<"\nPattern-resolved fields: "<<matched<<"\nExact-build reference fields: "<<reference<<"\nUnresolved fields: "<<unresolved<<"\nLive validation: "<<live.status<<"\nReflection names matched: "<<live.reflection_matches<<"\n\n";
    report<<"RVA values are relative to the game module. Native member values are structure offsets.\nReflection payload positions are metadata candidates, not automatic native C++ type guarantees.\nExact-build reference fields are emitted only for the embedded reference SHA256.\nNo old reference layout is emitted for a different executable. Unresolved fields are omitted from the C++ header.\nA game update can require a new pattern bank; this utility cannot guarantee every future build.\n";
    for(const auto& [name,r]:results)if(!resolved(r))report<<r.status<<": "<<name<<'\n';
    for(auto* stream:{&json,&csv,&hpp,&report,&live_file}){stream->flush();if(!*stream)throw std::runtime_error("Output write failed");}
    std::cout<<"Resolved by patterns: "<<matched<<" | exact-build reference: "<<reference<<" | unresolved: "<<unresolved<<"\nLive: "<<live.status<<" | reflected names: "<<live.reflection_matches<<" matched, "<<live.reflection_mismatches<<" mismatched\n";
}

Bytes fixture(){
    Bytes b(0x600);IMAGE_DOS_HEADER dos{};dos.e_magic=IMAGE_DOS_SIGNATURE;dos.e_lfanew=0x80;std::memcpy(b.data(),&dos,sizeof(dos));
    IMAGE_NT_HEADERS64 nt{};nt.Signature=IMAGE_NT_SIGNATURE;nt.FileHeader.Machine=IMAGE_FILE_MACHINE_AMD64;nt.FileHeader.NumberOfSections=2;nt.FileHeader.SizeOfOptionalHeader=sizeof(IMAGE_OPTIONAL_HEADER64);nt.OptionalHeader.Magic=IMAGE_NT_OPTIONAL_HDR64_MAGIC;nt.OptionalHeader.ImageBase=0x140000000;nt.OptionalHeader.SizeOfImage=0x3000;std::memcpy(b.data()+0x80,&nt,sizeof(nt));
    IMAGE_SECTION_HEADER text{},data{};text.VirtualAddress=0x1000;text.Misc.VirtualSize=text.SizeOfRawData=0x200;text.PointerToRawData=0x200;text.Characteristics=IMAGE_SCN_MEM_EXECUTE|IMAGE_SCN_MEM_READ;
    data.VirtualAddress=0x2000;data.Misc.VirtualSize=data.SizeOfRawData=0x200;data.PointerToRawData=0x400;data.Characteristics=IMAGE_SCN_MEM_READ|IMAGE_SCN_MEM_WRITE;
    const auto first=0x80+sizeof(nt);std::memcpy(b.data()+first,&text,sizeof(text));std::memcpy(b.data()+first+sizeof(text),&data,sizeof(data));
    const std::array<uint8_t,15> code{0x48,0x8d,0x0d,0xf9,0x0f,0,0,0x48,0x89,0x8e,0x58,0x09,0,0,0xc3};std::copy(code.begin(),code.end(),b.begin()+0x200);
    const char name[]="ownedUnitRef";std::memcpy(b.data()+0x400,name,sizeof(name));return b;
}
void self_test(){
    const auto require=[](bool b,const char* message){if(!b)throw std::runtime_error(message);};
    const std::array<uint8_t,8> data{0x48,0x8b,0x11,0x01,0x48,0x8b,0x99,0x01};
    require(Pattern("48 8B ?? 01").find(data)==std::vector<size_t>{0,4},"Wildcard scan/overlap regression");
    const std::array<uint8_t,5> overlapping{0xaa,0,0xaa,0,0xaa};
    require(Pattern("AA ?? AA").find(overlapping)==std::vector<size_t>{0,2},"Overlapping signatures must both be counted");
    for(const auto* invalid:{"?? ??","GG","4",""}){bool threw=false;try{Pattern p(invalid);(void)p;}catch(const std::exception&){threw=true;}require(threw,"Invalid pattern admitted");}
    const Rule r{"Reflection::Test::ownedUnitRef","48 8D 0D ?? ?? ?? ?? 48 89 8E ?? ?? ?? ?? C3",Kind::Reflection,3,4,7,0x848,"ownedUnitRef",10,4};
    auto bytes=fixture();PE pe(bytes);auto results=dump(pe,std::span(&r,1),false,false);
    require(results.at(r.name).value==0x970,"Changed member displacement must be extracted instead of copying the reference");
    // A second matching field name with a different native offset must remain ambiguous.
    std::copy(bytes.begin()+0x200,bytes.begin()+0x20f,bytes.begin()+0x220);const int32_t displacement=0x2000-0x1027;std::memcpy(bytes.data()+0x223,&displacement,4);bytes[0x22b]=0x0a;
    results=dump(PE(bytes),std::span(&r,1),false,false);require(!results.at(r.name).value&&results.at(r.name).status=="ambiguous","Ambiguity must not select the first match");
    const Rule reference{"Native::Test::member","",Kind::Reference,0,0,0,123,"",0,0};
    require(!dump(pe,std::span(&reference,1),false,false).at(reference.name).value,"Unknown build must not inherit a fixed reference member");
    auto bad=fixture();bad[0x3c]=0xff;bad[0x3d]=0xff;bad[0x3e]=0xff;bad[0x3f]=0x7f;bool threw=false;try{PE invalid(std::move(bad));}catch(const std::exception&){threw=true;}require(threw,"Malformed PE bounds must be rejected");
    require(quote("a\n\\\"")=="\"a\\u000a\\\\\\\"\"","JSON escaping regression");
    std::cout<<"DUMPER_SELF_TEST_PASS\n";
}
fs::path executable_path(){std::array<wchar_t,32768> name{};const auto n=GetModuleFileNameW(nullptr,name.data(),static_cast<DWORD>(name.size()));if(!n||n>=name.size())throw std::runtime_error("Cannot locate dumper executable");return fs::path(std::wstring(name.data(),n));}
fs::path default_output(){SYSTEMTIME t{};GetSystemTime(&t);wchar_t name[80]{};swprintf_s(name,L"%04u%02u%02u_%02u%02u%02u_%lu",t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute,t.wSecond,GetCurrentProcessId());return executable_path().parent_path()/L"dumps"/name;}
int run(int argc,wchar_t** argv){
    fs::path input,output;DWORD pid{};bool no_live=false,test=false;
    for(int i=1;i<argc;++i){const std::wstring_view arg=argv[i];
        if(arg==L"--help"||arg==L"-h"){std::cout<<"WT Offset Dumper (x64, C++20)\nUsage: wt-offset-dumper.exe [--exe PATH] [--pid PID] [--out EMPTY_DIRECTORY] [--no-live]\n       wt-offset-dumper.exe --self-test\nDefault: locate aces.exe, scan its file and validate readable live objects.\nExit: 0=all bank entries resolved; 2=partial or failed live validation; 1=fatal input/output error.\n";return 0;}
        if(arg==L"--no-live")no_live=true;
        else if(arg==L"--self-test")test=true;
        else if((arg==L"--exe"||arg==L"--out"||arg==L"--pid")&&i+1<argc){
            if(arg==L"--exe")input=argv[++i];else if(arg==L"--out")output=argv[++i];else{const auto text=utf8(argv[++i]);unsigned long id{};const auto parsed=std::from_chars(text.data(),text.data()+text.size(),id);if(parsed.ec!=std::errc{}||parsed.ptr!=text.data()+text.size()||!id)throw std::runtime_error("Invalid PID");pid=id;}
        }else throw std::runtime_error("Unknown argument or missing value: "+utf8(arg));
    }
    if(test){self_test();return 0;}
    if(!pid)pid=find_pid();
    if(input.empty()&&pid)input=process_path(pid);
    if(input.empty())throw std::runtime_error("aces.exe not found. Start the game or use --exe PATH");
    input=fs::absolute(input);if(output.empty())output=default_output();else output=fs::absolute(output);
    std::cout<<"Input: "<<utf8(input.wstring())<<"\n";
    PE pe(read_file(input));const auto digest=sha256(pe.bytes());const bool exact=digest==kReferenceSha;
    std::cout<<"SHA256: "<<digest<<"\nImage: "<<hex(pe.image_size)<<" | timestamp "<<hex(pe.timestamp)<<"\nReference build: "<<(exact?"exact":"different; fixed reference layout will be omitted")<<"\n";
    auto results=dump(pe,kRules,exact);
    const Live live=no_live?Live{}:validate_live(pid,pe,results);
    export_files(output,input,pe,digest,results,live);
    std::cout<<"Output: "<<utf8(output.wstring())<<"\n";
    const bool partial=std::any_of(results.begin(),results.end(),[](const auto& row){return !resolved(row.second);});
    const bool bad_live=live.reflection_mismatches||std::any_of(results.begin(),results.end(),[](const auto& row){return row.second.live_status=="read_failed";});
    return partial||bad_live||live.status=="read_failed"||live.status=="disk_process_build_mismatch"?2:0;
}
int wmain(int argc,wchar_t** argv){
    static_assert(sizeof(void*)==8);SetConsoleOutputCP(CP_UTF8);std::cout<<std::unitbuf;int code{};
    try{print_banner();code=run(argc,argv);}catch(const std::exception& e){std::cerr<<"ERROR: "<<e.what()<<'\n';code=1;}
    DWORD processes[2]{};if(argc==1&&_isatty(_fileno(stdin))&&GetConsoleProcessList(processes,2)==1){std::cout<<"Press Enter to close.\n";std::cin.get();}
    return code;
}
