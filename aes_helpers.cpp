#include "aes_common.h"

// ========== Helper Functions ==========
vector<uint8_t> hex_to_bytes(const string &hex)
{
    string hex_str = hex;
    if (hex_str.length() % 2 != 0)
    {
        hex_str = "0" + hex_str;
    }

    string out;

    StringSource ss(hex_str, true, new HexDecoder(new StringSink(out)));
    return vector<uint8_t>(out.begin(), out.end());
}

string bytes_to_hex(const vector<uint8_t> &b)
{
    if (b.empty())
        return "";
    string out;
    StringSource ss(b.data(), b.size(), true,
                    new HexEncoder(new StringSink(out), false));
    return out;
}

string bytes_to_base64(const vector<uint8_t> &b)
{
    if (b.empty())
        return "";
    string out;
    StringSource ss(b.data(), b.size(), true,
                    new Base64Encoder(new StringSink(out), false));
    return out;
}

vector<uint8_t> base64_to_bytes(const string &b64)
{
    string out;
    StringSource ss(b64, true, new Base64Decoder(new StringSink(out)));
    return vector<uint8_t>(out.begin(), out.end());
}

vector<uint8_t> read_file_bytes(const string &path)
{
    string buf;
    FileSource fs(path.c_str(), true, new StringSink(buf));
    return vector<uint8_t>(buf.begin(), buf.end());
}

void write_file_bytes(const string &path, const vector<uint8_t> &data)
{
    FileSink fs(path.c_str());
    if (!data.empty())
        fs.Put(data.data(), data.size());
    fs.MessageEnd();
}

uint64_t file_size_bytes(const string &path)
{
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs)
        return 0;
    return (uint64_t)ifs.tellg();
}

bool mode_needs_padding(const string &mode)
{
    return (mode == "ECB" || mode == "CBC");
}

bool is_stream_mode(const string &mode)
{
    return (mode == "CFB" || mode == "CFB1" || mode == "CFB8" || mode == "CFB128" ||
            mode == "OFB" || mode == "CTR");
}

bool is_aead_mode(const string &mode)
{
    return (mode == "GCM" || mode == "CCM");
}

// --- Bitwise Helpers ---
void shift_left_1_bit(vector<uint8_t> &reg)
{
    bool carry = false;
    for (int i = reg.size() - 1; i >= 0; i--)
    {
        bool next_carry = (reg[i] & 0x80) != 0;
        reg[i] = (reg[i] << 1) | (carry ? 1 : 0);
        carry = next_carry;
    }
}

bool get_msb(const vector<uint8_t> &reg)
{
    return (reg[0] & 0x80) != 0;
}

void set_lsb(vector<uint8_t> &reg, bool bit)
{
    if (bit)
        reg[reg.size() - 1] |= 0x01;
    else
        reg[reg.size() - 1] &= 0xFE;
}

bool get_bit(const vector<uint8_t> &data, size_t bit_index)
{
    size_t byte_index = bit_index / 8;
    uint8_t bit_pos = 7 - (bit_index % 8);
    if (byte_index >= data.size())
        throw std::runtime_error("Bit index out of bounds");
    return (data[byte_index] & (1 << bit_pos)) != 0;
}

void set_bit(vector<uint8_t> &data, size_t bit_index, bool value)
{
    size_t byte_index = bit_index / 8;
    uint8_t bit_pos = 7 - (bit_index % 8);
    if (byte_index >= data.size())
        throw std::runtime_error("Bit index out of bounds");

    if (value)
        data[byte_index] |= (1 << bit_pos);
    else
        data[byte_index] &= ~(1 << bit_pos);
}

void print_bits(const string &label, const vector<uint8_t> &data, size_t num_bits)
{
    if (num_bits == 0)
        num_bits = data.size() * 8;

    cout << label << ": ";
    for (size_t i = 0; i < num_bits && i < data.size() * 8; i++)
    {
        bool bit = get_bit(data, i);
        cout << (bit ? "1" : "0");
        if ((i + 1) % 8 == 0)
            cout << " ";
    }
    cout << " (hex: " << bytes_to_hex(data) << ")\n";
}

// --- JSON Helpers ---
string json_escape(const string &s)
{
    std::ostringstream oss;
    for (unsigned char c : s)
    {
        if (c == '\\')
            oss << "\\\\";
        else if (c == '"')
            oss << "\\\"";
        else if (c == '\n')
            oss << "\\n";
        else if (c == '\r')
            oss << "\\r";
        else if (c == '\t')
            oss << "\\t";
        else if (c < 0x20)
            oss << "\\u00" << std::hex << (int)c;
        else
            oss << c;
    }
    return oss.str();
}

string make_header_json(const std::map<string, string> &m)
{
    std::ostringstream oss;
    oss << "{\n";
    bool first = true;
    for (auto &kv : m)
    {
        if (!first)
            oss << ",\n";
        first = false;
        oss << "  \"" << kv.first << "\": \"" << json_escape(kv.second) << "\"";
    }
    oss << "\n}\n";
    return oss.str();
}

void write_header_json(const string &outpath, const string &jsontext)
{
    string hdr = outpath + ".json";
    std::ofstream ofs(hdr, std::ios::binary);
    ofs << jsontext;
}

optional<string> read_json_field(const string &json, const string &field)
{
    string pat = "\"" + field + "\"";
    auto pos = json.find(pat);
    if (pos == string::npos)
        return std::nullopt;

    auto colon = json.find(':', pos);
    if (colon == string::npos)
        return std::nullopt;

    auto q1 = json.find('"', colon + 1);
    if (q1 == string::npos)
        return std::nullopt;

    auto q2 = json.find('"', q1 + 1);
    if (q2 == string::npos)
        return std::nullopt;

    return json.substr(q1 + 1, q2 - q1 - 1);
}

optional<string> read_header_field_iv(const string &outpath)
{
    string hdr = outpath + ".json";
    std::ifstream ifs(hdr);
    if (!ifs)
        return std::nullopt;

    std::stringstream ss;
    ss << ifs.rdbuf();
    return read_json_field(ss.str(), "iv");
}