#include "aes_common.h"
#include <filesystem>
#include <ctime>

namespace fs = std::filesystem;

// ========== KAT (Known Answer Test) Functions ==========

struct KatTest
{
    string count;
    string op_type;
    string mode_str;
    vector<uint8_t> key;
    vector<uint8_t> iv;
    vector<uint8_t> pt;
    vector<uint8_t> ct;
    vector<uint8_t> aad;
    vector<uint8_t> tag;

    KatTest(string op, string mode) : op_type(op), mode_str(mode) {}
};

static optional<std::pair<string, string>> parse_kat_line(const string &line)
{
    string trimmed_line;
    auto start = std::find_if_not(line.begin(), line.end(), ::isspace);
    auto end = std::find_if_not(line.rbegin(), line.rend(), ::isspace).base();
    if (start >= end)
        return std::nullopt;
    trimmed_line = string(start, end);

    if (trimmed_line.empty())
        return std::nullopt;
    if (trimmed_line[0] == '#')
    {
        return std::make_pair("COMMENT", trimmed_line);
    }
    if (trimmed_line[0] == '[' && trimmed_line.back() == ']')
    {
        return std::make_pair("SECTION", trimmed_line.substr(1, trimmed_line.length() - 2));
    }
    auto eq_pos = trimmed_line.find(" = ");
    if (eq_pos == string::npos)
    {
        return std::nullopt;
    }
    string key = trimmed_line.substr(0, eq_pos);
    string val = trimmed_line.substr(eq_pos + 3);
    return std::make_pair(key, val);
}

static bool run_single_kat(const KatTest &test, AutoSeededRandomPool &rng, std::ofstream &kat_log)
{
    try
    {
        if (test.op_type == "ENCRYPT")
        {
            EncResult res = aes_encrypt_mode(
                test.mode_str,
                test.key,
                test.iv.empty() ? std::nullopt : optional<vector<uint8_t>>(test.iv),
                test.aad,
                test.pt,
                rng,
                false,
                true);

            if (res.ct != test.ct)
            {
                string fail_msg = "  FAIL (Count " + test.count + "): CT mismatch\n" +
                                  "    Key: " + bytes_to_hex(test.key) + "\n" +
                                  "    IV:  " + bytes_to_hex(test.iv) + "\n" +
                                  "    PT:  " + bytes_to_hex(test.pt) + "\n" +
                                  "    Expected CT: " + bytes_to_hex(test.ct) + "\n" +
                                  "    Got CT:      " + bytes_to_hex(res.ct) + "\n";
                kat_log << fail_msg;
                cerr << fail_msg; // Also print to stderr for immediate visibility
                return false;
            }
            if (!test.tag.empty() && res.tag && *res.tag != test.tag)
            {
                string fail_msg = "  FAIL (Count " + test.count + "): Tag mismatch\n" +
                                  "    Expected: " + bytes_to_hex(test.tag) + "\n" +
                                  "    Got:      " + bytes_to_hex(*res.tag) + "\n";
                kat_log << fail_msg;
                cerr << fail_msg;
                return false;
            }
            return true;
        }
        else if (test.op_type == "DECRYPT")
        {
            DecResult res = aes_decrypt_mode(
                test.mode_str,
                test.key,
                test.iv.empty() ? std::nullopt : optional<vector<uint8_t>>(test.iv),
                test.aad,
                test.ct,
                test.tag.empty() ? std::nullopt : optional<vector<uint8_t>>(test.tag),
                false,
                true);

            if (!res.auth_ok)
            {
                string fail_msg = "  FAIL (Count " + test.count + "): Auth failed\n";
                kat_log << fail_msg;
                cerr << fail_msg;
                return false;
            }

            if (res.pt != test.pt)
            {
                string fail_msg = "  FAIL (Count " + test.count + "): PT mismatch\n" +
                                  "    Key: " + bytes_to_hex(test.key) + "\n" +
                                  "    IV:  " + bytes_to_hex(test.iv) + "\n" +
                                  "    CT:  " + bytes_to_hex(test.ct) + "\n" +
                                  "    Expected PT: " + bytes_to_hex(test.pt) + "\n" +
                                  "    Got PT:      " + bytes_to_hex(res.pt) + "\n";
                kat_log << fail_msg;
                cerr << fail_msg;
                return false;
            }
            return true;
        }
    }
    catch (const std::exception &e)
    {
        string fail_msg = "  FAIL (Count " + test.count + "): Exception: " + string(e.what()) + "\n";
        kat_log << fail_msg;
        cerr << fail_msg;
        return false;
    }
    return false;
}

static string detect_mode_from_filename(const string &filename)
{
    string upper = filename;
    for (auto &c : upper)
        c = toupper(c);

    // Check for specific CFB variants first (most specific to least specific)
    if (upper.find("CFB8") != string::npos)
        return "CFB8";
    if (upper.find("CFB128") != string::npos)
        return "CFB128";
    if (upper.find("CFB1") != string::npos)
        return "CFB1";

    // Then check other modes
    if (upper.find("CBC") != string::npos)
        return "CBC";
    if (upper.find("ECB") != string::npos)
        return "ECB";
    if (upper.find("OFB") != string::npos)
        return "OFB";
    if (upper.find("CTR") != string::npos)
        return "CTR";
    if (upper.find("GCM") != string::npos)
        return "GCM";
    if (upper.find("CCM") != string::npos)
        return "CCM";
    if (upper.find("XTS") != string::npos)
        return "XTS";

    // Generic CFB last (defaults to CFB128)
    if (upper.find("CFB") != string::npos)
        return "CFB128";

    return "UNKNOWN";
}

// FIX 2: Improved mode detection from file content
static string detect_mode_from_content(std::ifstream &ifs)
{
    string line;
    string mode = "UNKNOWN";

    // Save current position
    auto pos = ifs.tellg();

    while (std::getline(ifs, line))
    {
        if (line.find("test data for") != string::npos)
        {
            // Check specific variants first
            if (line.find("CFB128") != string::npos)
                mode = "CFB128";
            else if (line.find("CFB8") != string::npos)
                mode = "CFB8";
            else if (line.find("CFB1") != string::npos)
                mode = "CFB1";
            else if (line.find("CBC") != string::npos)
                mode = "CBC";
            else if (line.find("ECB") != string::npos)
                mode = "ECB";
            else if (line.find("OFB") != string::npos)
                mode = "OFB";
            else if (line.find("CTR") != string::npos)
                mode = "CTR";
            else if (line.find("GCM") != string::npos)
                mode = "GCM";
            else if (line.find("CCM") != string::npos)
                mode = "CCM";
            else if (line.find("XTS") != string::npos)
                mode = "XTS";
            else if (line.find("CFB") != string::npos)
                mode = "CFB128";

            if (mode != "UNKNOWN")
                break;
        }
        // Stop at first section marker
        if (line.find('[') != string::npos)
            break;
    }

    // Restore position
    ifs.clear();
    ifs.seekg(pos);

    return mode;
}

void run_kat_tests(const string &folder_path, const Options &opt)
{
    std::ofstream kat_log("kat_log.txt", std::ios::app);
    if (!kat_log)
    {
        throw std::runtime_error("Failed to open kat_log.txt for writing");
    }

    time_t now = std::time(nullptr);
    cout << "Running Known Answer Tests (KAT) from: " << folder_path << "\n";
    kat_log << "========== KAT Run: " << std::asctime(std::localtime(&now));
    AutoSeededRandomPool rng;
    int total_files = 0;
    int total_tests = 0;
    int total_passed = 0;

    for (const auto &entry : fs::directory_iterator(folder_path))
    {
        const auto &path = entry.path();
        if (!entry.is_regular_file() || path.extension() != ".rsp")
        {
            continue;
        }

        total_files++;
        string filename = path.filename().string();
        cout << "\nTesting file: " << filename << " ... ";
        kat_log << "--- Testing File: " << filename << " ---\n";

        std::ifstream ifs(path);
        if (!ifs)
        {
            string err = "ERROR: Failed to open file: " + path.string() + "\n";
            kat_log << err;
            cerr << err;
            continue;
        }

        string current_mode = detect_mode_from_filename(filename);

        if (current_mode == "UNKNOWN")
        {
            current_mode = detect_mode_from_content(ifs);
        }

        if (current_mode == "UNKNOWN")
        {
            string warn = "WARNING: Could not determine cipher mode for " + filename + ". Skipping.\n";
            kat_log << warn;
            cerr << warn;
            continue;
        }

        cout << "[" << current_mode << "]\n";
        kat_log << "Detected mode: " << current_mode << "\n";

        // Reset to beginning of file
        ifs.clear();
        ifs.seekg(0);

        string line;
        string current_op;
        optional<KatTest> current_test = std::nullopt;
        int file_tests = 0;
        int file_passed = 0;

        while (std::getline(ifs, line))
        {
            auto kv = parse_kat_line(line);
            if (!kv)
                continue;

            if (kv->first == "SECTION")
            {
                current_op = kv->second;
                continue;
            }

            if (current_op.empty())
                continue;

            if (kv->first == "COUNT")
            {
                // Run previous test if exists
                if (current_test)
                {
                    bool pass = run_single_kat(current_test.value(), rng, kat_log);
                    string status = pass ? "PASS" : "FAIL";
                    kat_log << "  Test " << current_test->count << " (" << current_test->op_type << "): " << status << "\n";

                    total_tests++;
                    file_tests++;
                    if (pass)
                    {
                        total_passed++;
                        file_passed++;
                    }
                }

                // Start new test
                current_test.emplace(current_op, current_mode);
                current_test->count = kv->second;
            }
            else if (current_test)
            {
                if (kv->first == "KEY")
                    current_test->key = hex_to_bytes(kv->second);
                else if (kv->first == "IV")
                    current_test->iv = hex_to_bytes(kv->second);
                else if (kv->first == "NONCE")
                    current_test->iv = hex_to_bytes(kv->second);
                else if (current_mode == "CFB1")
                {
                    if (kv->first == "PLAINTEXT")
                    {
                        if (kv->second == "0")
                            current_test->pt = {0x00};
                        else if (kv->second == "1")
                            current_test->pt = {0x80};
                        else
                            current_test->pt = hex_to_bytes(kv->second);
                    }
                    else if (kv->first == "CIPHERTEXT")
                    {
                        if (kv->second == "0")
                            current_test->ct = {0x00};
                        else if (kv->second == "1")
                            current_test->ct = {0x80};
                        else
                            current_test->ct = hex_to_bytes(kv->second);
                    }
                    else if (kv->first == "AAD")
                        current_test->aad = hex_to_bytes(kv->second);
                    else if (kv->first == "TAG")
                        current_test->tag = hex_to_bytes(kv->second);
                }
                else if (kv->first == "PLAINTEXT")
                    current_test->pt = hex_to_bytes(kv->second);
                else if (kv->first == "CIPHERTEXT")
                    current_test->ct = hex_to_bytes(kv->second);
                else if (kv->first == "AAD")
                    current_test->aad = hex_to_bytes(kv->second);
                else if (kv->first == "TAG")
                    current_test->tag = hex_to_bytes(kv->second);
            }
        }

        // Run last test in file
        if (current_test)
        {
            bool pass = run_single_kat(current_test.value(), rng, kat_log);
            string status = pass ? "PASS" : "FAIL";
            kat_log << "  Test " << current_test->count << " (" << current_test->op_type << "): " << status << "\n";

            total_tests++;
            file_tests++;
            if (pass)
            {
                total_passed++;
                file_passed++;
            }
        }

        // FIX 4: Per-file summary
        kat_log << "File summary: " << file_passed << "/" << file_tests << " passed\n";
        cout << "  Result: " << file_passed << "/" << file_tests << " passed\n";
    }

    // FIX 5: Better final summary
    cout << "\n========================================\n";
    cout << "=== KAT Summary ===\n";
    cout << "Files Processed: " << total_files << "\n";
    cout << "Total Tests:     " << total_tests << "\n";
    cout << "Passed:          " << total_passed << "\n";
    cout << "Failed:          " << (total_tests - total_passed) << "\n";

    if (total_tests > 0)
    {
        double pass_rate = 100.0 * total_passed / total_tests;
        cout << "Pass Rate:       " << std::fixed << std::setprecision(2) << pass_rate << "%\n";
    }

    cout << "========================================\n";
    cout << "Detailed log written to kat_log.txt\n";

    kat_log << "\n--- Summary ---\n";
    kat_log << "Files Processed: " << total_files << "\n";
    kat_log << "Total Tests:     " << total_tests << "\n";
    kat_log << "Passed:          " << total_passed << "\n";
    kat_log << "Failed:          " << (total_tests - total_passed) << "\n";

    if (total_tests > 0)
    {
        double pass_rate = 100.0 * total_passed / total_tests;
        kat_log << "Pass Rate:       " << std::fixed << std::setprecision(2) << pass_rate << "%\n";
    }

    kat_log << "========== KAT Run End ==========\n\n";
}