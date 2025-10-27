#pragma once

#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <map>
#include <optional>
#include <ctime>
#include <algorithm>
#include <stdexcept>

// Crypto++ Headers
#include <osrng.h>
#include <hex.h>
#include <base64.h>
#include <files.h>
#include <filters.h>
#include <modes.h>
#include <xts.h>
#include <gcm.h>
#include <ccm.h>
#include <aes.h>
#include <secblock.h>
#include <cryptlib.h>

// Common Namespaces
using namespace CryptoPP;
using std::cerr;
using std::cout;
using std::endl;
using std::optional;
using std::string;
using std::vector;

// ========== CLI Options Struct ==========
struct Options
{
    string cmd;
    optional<string> inpath;
    optional<string> outpath;
    optional<string> text;
    optional<string> keyfile;
    optional<string> keyhex;
    optional<string> ivhex;
    optional<string> noncehex;
    optional<string> aad_hex;
    optional<string> aad_file;
    optional<string> kat_folder;
    string mode = "GCM";
    bool aead = false;
    string encode = "hex";
    bool allow_ecb = false;
    bool verbose = false;
    bool no_padding = false;
};

// ========== Result Structs ==========
struct EncResult
{
    vector<uint8_t> ct;
    optional<vector<uint8_t>> tag;
    vector<uint8_t> iv;
    string note;
};

struct DecResult
{
    vector<uint8_t> pt;
    bool auth_ok = true;
    string note;
};

// ========== Function Declarations ==========

// --- Helper Functions ---
vector<uint8_t> hex_to_bytes(const string &hex);
string bytes_to_hex(const vector<uint8_t> &b);
string bytes_to_base64(const vector<uint8_t> &b);
vector<uint8_t> base64_to_bytes(const string &b64);
vector<uint8_t> read_file_bytes(const string &path);
void write_file_bytes(const string &path, const vector<uint8_t> &data);
uint64_t file_size_bytes(const string &path);
bool mode_needs_padding(const string &mode);
bool is_stream_mode(const string &mode);
bool is_aead_mode(const string& mode);

// --- JSON Helpers ---
void shift_left_1_bit(vector<uint8_t> &reg);
bool get_msb(const vector<uint8_t> &reg);
void set_lsb(vector<uint8_t> &reg, bool bit);
bool get_bit(const vector<uint8_t> &data, size_t bit_index);
void set_bit(vector<uint8_t> &data, size_t bit_index, bool value);
void print_bits(const string &label, const vector<uint8_t> &data, size_t num_bits = 0);
string json_escape(const string &s);
string make_header_json(const std::map<string, string> &m);
void write_header_json(const string &outpath, const string &jsontext);
optional<string> read_json_field(const string &json, const string &field);
optional<string> read_header_field_iv(const string &outpath);

// --- CLI & Loading ---
Options parse_cli(int argc, char **argv);
vector<uint8_t> load_key(const Options &o);
vector<uint8_t> load_aad(const Options &opt);

// --- Core Crypto Functions ---
EncResult aes_encrypt_mode(
    const string &mode,
    const vector<uint8_t> &key,
    const optional<vector<uint8_t>> &maybe_iv,
    const vector<uint8_t> &aad,
    const vector<uint8_t> &pt,
    AutoSeededRandomPool &rng,
    bool verbose,
    bool no_padding = false
);

DecResult aes_decrypt_mode(
    const string &mode,
    const vector<uint8_t> &key,
    const optional<vector<uint8_t>> &maybe_iv,
    const vector<uint8_t> &aad,
    const vector<uint8_t> &ct,
    const optional<vector<uint8_t>> &tag,
    bool verbose,
    bool no_padding = false
);

// --- KAT Runner Function ---
void run_kat_tests(const string &folder_path, const Options &opt);