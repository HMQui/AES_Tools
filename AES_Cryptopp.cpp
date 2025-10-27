#include "aes_common.h"

vector<uint8_t> aes_cfb1_encrypt(
    const vector<uint8_t> &key,
    vector<uint8_t> iv,
    const vector<uint8_t> &pt)
{
    if (iv.size() != 16)
        throw std::runtime_error("CFB1 requires 16-byte IV");

    AES::Encryption aes_enc(key.data(), key.size());
    vector<uint8_t> temp_block(16);
    vector<uint8_t> ct(pt.size(), 0); // Initialize to zeros

    size_t total_bits = (pt.size() == 1) ? 1 : (pt.size() * 8);

    for (size_t i = 0; i < total_bits; i++)
    {
        // Step 1: Encrypt current IV
        aes_enc.ProcessBlock(iv.data(), temp_block.data());

        // Step 2: Extract MSB of encrypted block (leftmost bit = bit 0)
        bool keystream_bit = get_msb(temp_block);

        // Step 3: Get plaintext bit
        bool pt_bit = get_bit(pt, i);

        // Step 4: XOR to get ciphertext bit
        bool ct_bit = pt_bit ^ keystream_bit;

        // Step 5: Set ciphertext bit
        set_bit(ct, i, ct_bit);

        // Step 6: Update IV for next iteration
        // Shift IV left by 1 bit
        shift_left_1_bit(iv);

        // Step 7: Insert ciphertext bit at rightmost position (LSB)
        set_lsb(iv, ct_bit);
    }

    return ct;
}

vector<uint8_t> aes_cfb1_decrypt(
    const vector<uint8_t> &key,
    vector<uint8_t> iv,
    const vector<uint8_t> &ct)
{
    if (iv.size() != 16)
        throw std::runtime_error("CFB1 requires 16-byte IV");

    AES::Encryption aes_enc(key.data(), key.size()); // Note: still use Encryption!
    vector<uint8_t> temp_block(16);
    vector<uint8_t> pt(ct.size(), 0); // Initialize to zeros

    size_t total_bits = (pt.size() == 1) ? 1 : (pt.size() * 8);

    for (size_t i = 0; i < total_bits; i++)
    {
        // Step 1: Encrypt current IV
        aes_enc.ProcessBlock(iv.data(), temp_block.data());

        // Step 2: Extract MSB of encrypted block
        bool keystream_bit = get_msb(temp_block);

        // Step 3: Get ciphertext bit
        bool ct_bit = get_bit(ct, i);

        // Step 4: XOR to get plaintext bit
        bool pt_bit = ct_bit ^ keystream_bit;

        // Step 5: Set plaintext bit
        set_bit(pt, i, pt_bit);

        // Step 6: Update IV for next iteration
        shift_left_1_bit(iv);

        // Step 7: Insert ciphertext bit at LSB (use CT bit, not PT bit!)
        set_lsb(iv, ct_bit);
    }

    return pt;
}

// ========== CLI Options ==========
Options parse_cli(int argc, char **argv)
{
    Options o;
    int i = 1;

    while (i < argc)
    {
        string a = argv[i++];

        if (a == "enc" || a == "dec")
        {
            if (!o.cmd.empty())
                throw std::runtime_error("Multiple commands specified");
            o.cmd = a;
        }
        else if (a == "--in" && i < argc)
            o.inpath = argv[i++];
        else if (a == "--out" && i < argc)
            o.outpath = argv[i++];
        else if (a == "--text" && i < argc)
            o.text = argv[i++];
        else if (a == "--key" && i < argc)
            o.keyfile = argv[i++];
        else if (a == "--key-hex" && i < argc)
            o.keyhex = argv[i++];
        else if (a == "--iv" && i < argc)
            o.ivhex = argv[i++];
        else if (a == "--nonce" && i < argc)
            o.noncehex = argv[i++];
        else if (a == "--mode" && i < argc)
            o.mode = argv[i++];
        else if (a == "--aead")
            o.aead = true;
        else if (a == "--encode" && i < argc)
            o.encode = argv[i++];
        else if (a == "--allow-ecb")
            o.allow_ecb = true;
        else if (a == "--aad-hex" && i < argc)
            o.aad_hex = argv[i++];
        else if (a == "--aad-file" && i < argc)
            o.aad_file = argv[i++];
        else if (a == "--kat" && i < argc)
        {
            if (!o.cmd.empty())
                throw std::runtime_error("Cannot use --kat with 'enc' or 'dec' command");
            o.cmd = "kat";
            o.kat_folder = argv[i++];
        }
        else if (a == "--no-padding")
            o.no_padding = true;
        else if (a == "--verbose")
            o.verbose = true;
        else
            throw std::runtime_error("Unknown option: " + a);
    }

    return o;
}

// ========== Key/AAD Loading ==========
vector<uint8_t> load_key(const Options &o)
{
    if (o.keyfile)
        return read_file_bytes(*o.keyfile);
    if (o.keyhex)
        return hex_to_bytes(*o.keyhex);
    throw std::runtime_error("No key provided. Use --key or --key-hex.");
}

vector<uint8_t> load_aad(const Options &opt)
{
    if (opt.aad_hex)
        return hex_to_bytes(*opt.aad_hex);
    if (opt.aad_file)
        return read_file_bytes(*opt.aad_file);
    return {};
}

// ========== AES Encryption Implementation ==========
EncResult aes_encrypt_mode(
    const string &mode,
    const vector<uint8_t> &key,
    const optional<vector<uint8_t>> &maybe_iv,
    const vector<uint8_t> &aad,
    const vector<uint8_t> &pt,
    AutoSeededRandomPool &rng,
    bool verbose,
    bool no_padding)
{
    EncResult r;
    const size_t AES_BLOCK = AES::BLOCKSIZE;

    auto gen_iv = [&](size_t L)
    {
        SecByteBlock sb(L);
        rng.GenerateBlock(sb, L);
        return vector<uint8_t>(sb.begin(), sb.end());
    };

    vector<uint8_t> iv;
    if (maybe_iv)
        iv = *maybe_iv;

    // ========== ECB MODE ==========
    if (mode == "ECB")
    {
        if (!iv.empty()) r.note = "ECB ignores IV";

        if (pt.size() % AES_BLOCK != 0 && verbose)
        {
            cerr << "NOTE: Input size " << pt.size() << " bytes (not block-aligned). PKCS7 padding will be added.\n";
        }

        ECB_Mode<AES>::Encryption enc;
        SecByteBlock keyb(key.data(), key.size());
        enc.SetKey(keyb, keyb.size());

        string cipher_s;
        StringSource ss(pt.data(), pt.size(), true,
            new StreamTransformationFilter(enc, new StringSink(cipher_s), no_padding ? StreamTransformationFilter::NO_PADDING : StreamTransformationFilter::PKCS_PADDING));

        r.ct.assign(cipher_s.begin(), cipher_s.end());
        return r;
    }

    // ========== CBC MODE ==========
    if (mode == "CBC")
    {
        if (iv.empty())
            iv = gen_iv(AES_BLOCK);
        if (iv.size() != AES_BLOCK)
            throw std::runtime_error("CBC requires IV length = 16");

        r.iv = iv;

        if (pt.size() % AES_BLOCK != 0 && verbose)
        {
            cerr << "NOTE: Input size " << pt.size() << " bytes (not block-aligned). PKCS7 padding will be added.\n";
        }

        CBC_Mode<AES>::Encryption enc;
        SecByteBlock keyb(key.data(), key.size());
        enc.SetKeyWithIV(keyb, keyb.size(), iv.data(), iv.size());

        string cipher_s;
        StringSource ss(pt.data(), pt.size(), true,
                        new StreamTransformationFilter(enc, new StringSink(cipher_s), no_padding ? StreamTransformationFilter::NO_PADDING : StreamTransformationFilter::PKCS_PADDING));

        r.ct.assign(cipher_s.begin(), cipher_s.end());
        return r;
    }

    // ========== CFB MODES ==========
    if (mode == "CFB8" || mode == "CFB128" || mode == "CFB")
    {
        if (iv.empty())
            iv = gen_iv(AES_BLOCK);
        if (iv.size() != AES_BLOCK)
            throw std::runtime_error("CFB requires IV length = 16");

        r.iv = iv;
        SecByteBlock keyb(key.data(), key.size());
        string cipher_s;

        AlgorithmParameters params;
        if (mode == "CFB8")
        {
            params = MakeParameters(Name::FeedbackSize(), 1)(Name::IV(), ConstByteArrayParameter(iv));
        }
        else
        {
            params = MakeParameters(Name::FeedbackSize(), 16)(Name::IV(), ConstByteArrayParameter(iv));
        }

        CFB_Mode<AES>::Encryption enc;
        enc.SetKey(keyb, keyb.size(), params);

        StringSource ss(pt.data(), pt.size(), true,
            new StreamTransformationFilter(enc, new StringSink(cipher_s), StreamTransformationFilter::NO_PADDING));

        r.ct.assign(cipher_s.begin(), cipher_s.end());
        return r;
    }

    // ========== CFB1 MODE ==========
    if (mode == "CFB1")
    {
        if (iv.empty())
            iv = gen_iv(AES_BLOCK);
        if (iv.size() != AES_BLOCK)
            throw std::runtime_error("CFB1 requires IV length = 16");

        r.iv = iv;
        r.ct = aes_cfb1_encrypt(key, iv, pt);
        return r;
    }

    // ========== OFB MODE ==========
    if (mode == "OFB")
    {
        if (iv.empty())
            iv = gen_iv(AES_BLOCK);
        if (iv.size() != AES_BLOCK)
            throw std::runtime_error("OFB requires IV length = 16");

        r.iv = iv;
        OFB_Mode<AES>::Encryption enc;
        SecByteBlock keyb(key.data(), key.size());
        enc.SetKeyWithIV(keyb, keyb.size(), iv.data(), iv.size());

        string cipher_s;
        StringSource ss(pt.data(), pt.size(), true,
                        new StreamTransformationFilter(enc, new StringSink(cipher_s), StreamTransformationFilter::NO_PADDING));

        r.ct.assign(cipher_s.begin(), cipher_s.end());
        return r;
    }

    // ========== CTR MODE ==========
    if (mode == "CTR")
    {
        if (iv.empty())
            iv = gen_iv(AES_BLOCK);
        if (iv.size() != AES_BLOCK)
            throw std::runtime_error("CTR requires IV length = 16");

        r.iv = iv;
        CTR_Mode<AES>::Encryption enc;
        SecByteBlock keyb(key.data(), key.size());
        enc.SetKeyWithIV(keyb, keyb.size(), iv.data(), iv.size());

        string cipher_s;
        StringSource ss(pt.data(), pt.size(), true,
                        new StreamTransformationFilter(enc, new StringSink(cipher_s),
                                                       StreamTransformationFilter::NO_PADDING));

        r.ct.assign(cipher_s.begin(), cipher_s.end());
        return r;
    }

    // ========== XTS MODE ==========
    if (mode == "XTS")
    {
        if (key.size() % 2 != 0)
            throw std::runtime_error("XTS requires even-length key (two concatenated AES keys)");

        size_t half = key.size() / 2;
        if (!(half == 16 || half == 24 || half == 32))
            throw std::runtime_error("XTS underlying AES key must be 128/192/256 bits");

        if (pt.size() < 16)
            throw std::runtime_error("XTS requires at least 16 bytes of plaintext");

        if (iv.empty())
            iv = gen_iv(16);
        if (iv.size() != 16)
            throw std::runtime_error("XTS tweak must be 16 bytes");

        r.iv = iv;
        XTS_Mode<AES>::Encryption enc;
        SecByteBlock keyb(key.data(), key.size());
        enc.SetKeyWithIV(keyb, keyb.size(), iv.data(), iv.size());

        string cipher_s;
        StringSource ss(pt.data(), pt.size(), true,
                        new StreamTransformationFilter(enc, new StringSink(cipher_s),
                                                       StreamTransformationFilter::NO_PADDING));

        r.ct.assign(cipher_s.begin(), cipher_s.end());
        return r;
    }

    // ========== GCM MODE ==========
    if (mode == "GCM")
    {
        const size_t TAG_SIZE = 16;

        if (iv.empty())
            iv = gen_iv(12); // Recommended 96-bit nonce
        if (iv.size() < 1)
            throw std::runtime_error("GCM nonce must be at least 1 byte (12 recommended)");

        r.iv = iv;

        GCM<AES>::Encryption enc;
        SecByteBlock keyb(key.data(), key.size());
        enc.SetKeyWithIV(keyb, keyb.size(), iv.data(), iv.size());

        string cipher;
        AuthenticatedEncryptionFilter aef(enc, new StringSink(cipher), false, TAG_SIZE);

        // AAD first
        if (!aad.empty())
            aef.ChannelPut(AAD_CHANNEL, aad.data(), aad.size());
        aef.ChannelMessageEnd(AAD_CHANNEL);

        // Plaintext
        aef.ChannelPut(DEFAULT_CHANNEL, pt.data(), pt.size());
        aef.ChannelMessageEnd(DEFAULT_CHANNEL);

        if (cipher.size() < TAG_SIZE)
            throw std::runtime_error("GCM output too small");

        size_t ct_len = cipher.size() - TAG_SIZE;
        r.ct.assign(cipher.begin(), cipher.begin() + ct_len);
        r.tag = vector<uint8_t>(cipher.begin() + ct_len, cipher.end());

        return r;
    }

    // ========== CCM MODE ==========
    if (mode == "CCM")
    {
        const size_t TAG_SIZE = 16;

        if (iv.empty())
            iv = gen_iv(12);
        if (iv.size() < 7 || iv.size() > 13)
            throw std::runtime_error("CCM nonce must be 7-13 bytes");

        r.iv = iv;

        CCM<AES, TAG_SIZE>::Encryption enc;
        SecByteBlock keyb(key.data(), key.size());
        enc.SetKeyWithIV(keyb, keyb.size(), iv.data(), iv.size());
        enc.SpecifyDataLengths(aad.size(), pt.size(), 0);

        string cipher;
        AuthenticatedEncryptionFilter aef(enc, new StringSink(cipher),
                                          false, TAG_SIZE);

        if (!aad.empty())
            aef.ChannelPut(AAD_CHANNEL, aad.data(), aad.size());
        aef.ChannelMessageEnd(AAD_CHANNEL);

        aef.ChannelPut(DEFAULT_CHANNEL, pt.data(), pt.size());
        aef.ChannelMessageEnd(DEFAULT_CHANNEL);

        if (cipher.size() < TAG_SIZE)
            throw std::runtime_error("CCM output too small");

        size_t ct_len = cipher.size() - TAG_SIZE;
        r.ct.assign(cipher.begin(), cipher.begin() + ct_len);
        r.tag = vector<uint8_t>(cipher.begin() + ct_len, cipher.end());

        return r;
    }

    throw std::runtime_error("Unsupported encryption mode: " + mode);
}

// ========== AES Decryption Implementation ==========
DecResult aes_decrypt_mode(
    const string &mode,
    const vector<uint8_t> &key,
    const optional<vector<uint8_t>> &maybe_iv,
    const vector<uint8_t> &aad,
    const vector<uint8_t> &ct,
    const optional<vector<uint8_t>> &tag,
    bool verbose,
    bool no_padding)
{
    DecResult r;
    const size_t AES_BLOCK = AES::BLOCKSIZE;

    // ========== ECB MODE ==========
    if (mode == "ECB")
    {
        ECB_Mode<AES>::Decryption dec;
        SecByteBlock keyb(key.data(), key.size());
        dec.SetKey(keyb, keyb.size());

        string plain_s;
        StringSource ss(ct.data(), ct.size(), true,
            new StreamTransformationFilter(dec, new StringSink(plain_s), no_padding ? StreamTransformationFilter::NO_PADDING : StreamTransformationFilter::PKCS_PADDING));

        r.pt.assign(plain_s.begin(), plain_s.end());
        return r;
    }

    // ========== CBC MODE ==========
    if (mode == "CBC")
    {
        if (!maybe_iv)
            throw std::runtime_error("CBC requires IV for decryption");

        auto iv = *maybe_iv;
        if (iv.size() != AES_BLOCK)
            throw std::runtime_error("CBC requires IV length = 16");

        CBC_Mode<AES>::Decryption dec;
        SecByteBlock keyb(key.data(), key.size());
        dec.SetKeyWithIV(keyb, keyb.size(), iv.data(), iv.size());

        string plain_s;
        StringSource ss(ct.data(), ct.size(), true,
            new StreamTransformationFilter(dec, new StringSink(plain_s), no_padding ? StreamTransformationFilter::NO_PADDING : StreamTransformationFilter::PKCS_PADDING));;

        r.pt.assign(plain_s.begin(), plain_s.end());
        return r;
    }

    // ========== STREAM MODES (CFB/OFB/CTR) ==========
    if (mode == "CFB8" || mode == "CFB128" || mode == "CFB" ||
        mode == "OFB" || mode == "CTR")
    {

        if (!maybe_iv)
            throw std::runtime_error(mode + " requires IV for decryption");

        auto iv = *maybe_iv;
        if (iv.size() != AES_BLOCK)
            throw std::runtime_error(mode + " requires IV length = 16");

        SecByteBlock keyb(key.data(), key.size());
        string plain_s;

        if (mode == "CFB8")
        {
            AlgorithmParameters params = MakeParameters(Name::FeedbackSize(), 1)(Name::IV(), ConstByteArrayParameter(iv));
            CFB_Mode<AES>::Decryption dec;
            dec.SetKey(keyb, keyb.size(), params);
            StringSource ss(ct.data(), ct.size(), true,
                            new StreamTransformationFilter(dec, new StringSink(plain_s),
                                                           StreamTransformationFilter::NO_PADDING));
        }
        else if (mode == "CFB128" || mode == "CFB")
        {
            AlgorithmParameters params = MakeParameters(Name::FeedbackSize(), 16)(Name::IV(), ConstByteArrayParameter(iv));
            CFB_Mode<AES>::Decryption dec;
            dec.SetKey(keyb, keyb.size(), params);
            StringSource ss(ct.data(), ct.size(), true,
                            new StreamTransformationFilter(dec, new StringSink(plain_s),
                                                           StreamTransformationFilter::NO_PADDING));
        }
        else if (mode == "OFB")
        {
            OFB_Mode<AES>::Decryption dec;
            dec.SetKeyWithIV(keyb, keyb.size(), iv.data(), iv.size());
            StringSource ss(ct.data(), ct.size(), true,
                            new StreamTransformationFilter(dec, new StringSink(plain_s),
                                                           StreamTransformationFilter::NO_PADDING));
        }
        else if (mode == "CTR")
        {
            CTR_Mode<AES>::Decryption dec;
            dec.SetKeyWithIV(keyb, keyb.size(), iv.data(), iv.size());
            StringSource ss(ct.data(), ct.size(), true,
                            new StreamTransformationFilter(dec, new StringSink(plain_s),
                                                           StreamTransformationFilter::NO_PADDING));
        }

        r.pt.assign(plain_s.begin(), plain_s.end());
        return r;
    }

    // ========== CFB1 MODE ==========
    if (mode == "CFB1")
    {
        if (!maybe_iv)
            throw std::runtime_error("CFB1 requires IV for decryption");

        auto iv = *maybe_iv;
        if (iv.size() != 16)
            throw std::runtime_error("CFB1 requires IV length = 16");

        r.pt = aes_cfb1_decrypt(key, iv, ct);
        return r;
    }

    // ========== XTS MODE ==========
    if (mode == "XTS")
    {
        if (!maybe_iv)
            throw std::runtime_error("XTS requires tweak for decryption");

        auto iv = *maybe_iv;
        if (iv.size() != 16)
            throw std::runtime_error("XTS tweak must be 16 bytes");

        if (key.size() % 2 != 0)
            throw std::runtime_error("XTS requires even-length key");

        if (ct.size() < 16)
            throw std::runtime_error("XTS requires at least 16 bytes of ciphertext");

        XTS_Mode<AES>::Decryption dec;
        SecByteBlock keyb(key.data(), key.size());
        dec.SetKeyWithIV(keyb, keyb.size(), iv.data(), iv.size());

        string plain_s;
        StringSource ss(ct.data(), ct.size(), true,
                        new StreamTransformationFilter(dec, new StringSink(plain_s), StreamTransformationFilter::NO_PADDING));

        r.pt.assign(plain_s.begin(), plain_s.end());
        return r;
    }

    // ========== GCM MODE ==========
    if (mode == "GCM")
    {
        if (!maybe_iv)
            throw std::runtime_error("GCM requires nonce for decryption");
        if (!tag)
            throw std::runtime_error("GCM requires tag for authentication");

        auto iv = *maybe_iv;
        size_t tagSize = tag->size();

        GCM<AES>::Decryption dec;
        SecByteBlock keyb(key.data(), key.size());
        dec.SetKeyWithIV(keyb, keyb.size(), iv.data(), iv.size());

        string recovered;

        try
        {
            AuthenticatedDecryptionFilter adf(dec,
                new StringSink(recovered), AuthenticatedDecryptionFilter::MAC_AT_END | AuthenticatedDecryptionFilter::THROW_EXCEPTION, tagSize);

            if (!aad.empty())
                adf.ChannelPut(AAD_CHANNEL, aad.data(), aad.size());
            adf.ChannelMessageEnd(AAD_CHANNEL);

            adf.ChannelPut(DEFAULT_CHANNEL, ct.data(), ct.size());
            adf.ChannelPut(DEFAULT_CHANNEL, tag->data(), tag->size());
            adf.ChannelMessageEnd(DEFAULT_CHANNEL);

            r.auth_ok = adf.GetLastResult();
        }
        catch (const Exception &e)
        {
            r.auth_ok = false;
            r.note = "GCM authentication failed: " + string(e.what());
        }

        r.pt.assign(recovered.begin(), recovered.end());
        return r;
    }

    // ========== CCM MODE ==========
    if (mode == "CCM")
    {
        if (!maybe_iv)
            throw std::runtime_error("CCM requires nonce for decryption");
        if (!tag)
            throw std::runtime_error("CCM requires tag for authentication");

        auto iv = *maybe_iv;
        if (iv.size() < 7 || iv.size() > 13)
            throw std::runtime_error("CCM nonce must be 7-13 bytes");

        size_t tagSize = tag->size();

        CCM<AES, 16>::Decryption dec;
        SecByteBlock keyb(key.data(), key.size());
        dec.SetKeyWithIV(keyb, keyb.size(), iv.data(), iv.size());
        dec.SpecifyDataLengths(aad.size(), ct.size(), 0);

        string recovered;

        try
        {
            AuthenticatedDecryptionFilter adf(dec,
                                              new StringSink(recovered),
                                              AuthenticatedDecryptionFilter::MAC_AT_END |
                                                  AuthenticatedDecryptionFilter::THROW_EXCEPTION,
                                              tagSize);

            if (!aad.empty())
                adf.ChannelPut(AAD_CHANNEL, aad.data(), aad.size());
            adf.ChannelMessageEnd(AAD_CHANNEL);

            adf.ChannelPut(DEFAULT_CHANNEL, ct.data(), ct.size());
            adf.ChannelPut(DEFAULT_CHANNEL, tag->data(), tag->size());
            adf.ChannelMessageEnd(DEFAULT_CHANNEL);

            r.auth_ok = adf.GetLastResult();
        }
        catch (const Exception &e)
        {
            r.auth_ok = false;
            r.note = "CCM authentication failed: " + string(e.what());
        }

        r.pt.assign(recovered.begin(), recovered.end());
        return r;
    }

    throw std::runtime_error("Unsupported decryption mode: " + mode);
}

// ========== Main Entry Point ==========
int main(int argc, char **argv)
{
    try
    {
        if (argc < 2)
        {
            cout << "Usage: " << argv[0] << " enc|dec [options]\n";
            cout << "Options:\n";
            cout << "  --in FILE          Input file\n";
            cout << "  --text TEXT        Input text\n";
            cout << "  --out FILE         Output file\n";
            cout << "  --key FILE         Key file\n";
            cout << "  --key-hex HEX      Key as hex string\n";
            cout << "  --iv HEX           IV as hex string\n";
            cout << "  --nonce HEX        Nonce as hex string\n";
            cout << "  --mode MODE        Cipher mode (ECB,CBC,CFB,OFB,CTR,XTS,GCM,CCM)\n";
            cout << "  --aead             Enable AEAD mode handling\n";
            cout << "  --aad-hex HEX      Additional authenticated data (hex)\n";
            cout << "  --aad-file FILE    Additional authenticated data (file)\n";
            cout << "  --encode TYPE      Output encoding (hex|base64|raw)\n";
            cout << "  --allow-ecb        Allow ECB for large files\n";
            cout << "  --verbose          Verbose output\n";
            return 0;
        }

        Options opt = parse_cli(argc, argv);

        if (opt.cmd == "kat")
        {
            if (!opt.kat_folder)
                throw std::runtime_error("No folder specified for --kat");

            run_kat_tests(*opt.kat_folder, opt);
            return 0; // Kết thúc sau khi chạy KAT
        }
        else if (opt.cmd.empty())
            throw std::runtime_error("No command specified. Use 'enc' or 'dec'.");

        // Normalize mode to uppercase
        for (auto &c : opt.mode)
            if (c >= 'a' && c <= 'z')
                c = c - 'a' + 'A';

        // Load input
        vector<uint8_t> input_bytes;
        if (opt.inpath)
            input_bytes = read_file_bytes(*opt.inpath);
        else if (opt.text)
            input_bytes = vector<uint8_t>(opt.text->begin(), opt.text->end());
        else
            throw std::runtime_error("No input specified. Use --in or --text.");

        // Load key
        vector<uint8_t> key = load_key(opt);
        if (key.empty())
            throw std::runtime_error("Key is empty");

        // Validate key size
        if (key.size() != 16 && key.size() != 24 && key.size() != 32)
        {
            if (opt.mode != "XTS" || (key.size() != 32 && key.size() != 48 && key.size() != 64))
                throw std::runtime_error("Invalid key size. Use 16, 24, or 32 bytes (XTS: 32, 48, or 64)");
        }

        // ECB safety check
        if (opt.mode == "ECB")
        {
            if (!opt.allow_ecb)
                cerr << "WARNING: ECB mode is insecure and should only be used for pedagogy!\n";

            if (opt.inpath)
            {
                uint64_t sz = file_size_bytes(*opt.inpath);
                if (sz > 16 * 1024 && !opt.allow_ecb)
                    throw std::runtime_error("ECB blocked for files > 16 KiB. Use --allow-ecb to override.");
            }
        }

        // Load IV/nonce
        optional<vector<uint8_t>> iv_opt = std::nullopt;
        if (opt.ivhex)
            iv_opt = hex_to_bytes(*opt.ivhex);
        else if (opt.noncehex)
            iv_opt = hex_to_bytes(*opt.noncehex);

        // Load AAD
        vector<uint8_t> aad = load_aad(opt);

        AutoSeededRandomPool rng;

        // ========== ENCRYPTION ==========
        if (opt.cmd == "enc")
        {
            // Check for IV reuse on CTR/GCM/CCM
            if (opt.outpath && (opt.mode == "CTR" || opt.mode == "GCM" || opt.mode == "CCM"))
            {
                auto existing_iv_hex = read_header_field_iv(*opt.outpath);
                if (existing_iv_hex && opt.ivhex && (*opt.ivhex == *existing_iv_hex))
                {
                    throw std::runtime_error(
                        "SECURITY ERROR: IV reuse detected for " + opt.mode +
                        ". This is catastrophic for security. Use a new IV or remove existing output file.");
                }
                if (existing_iv_hex && opt.noncehex && (*opt.noncehex == *existing_iv_hex))
                {
                    throw std::runtime_error(
                        "SECURITY ERROR: Nonce reuse detected for " + opt.mode +
                        ". This is catastrophic for security. Use a new nonce or remove existing output file.");
                }
            }

            // Auto-enable AEAD handling for AEAD modes
            if ((opt.mode == "GCM" || opt.mode == "CCM") && !opt.aead)
            {
                if (opt.verbose)
                    cerr << "NOTE: " << opt.mode << " is an AEAD mode. Automatically enabling AEAD handling.\n";
                opt.aead = true;
            }

            // Perform encryption
            EncResult enc = aes_encrypt_mode(opt.mode, key, iv_opt, aad, input_bytes, rng, opt.verbose, opt.no_padding);

            // Encode output
            vector<uint8_t> outbytes;
            string actual_encode = opt.encode;

            if (opt.encode == "raw")
            {
                outbytes = enc.ct;
            }
            else if (opt.encode == "hex")
            {
                string h = bytes_to_hex(enc.ct);
                outbytes.assign(h.begin(), h.end());
            }
            else if (opt.encode == "base64")
            {
                string b = bytes_to_base64(enc.ct);
                outbytes.assign(b.begin(), b.end());
            }
            else
            {
                throw std::runtime_error("Unknown encoding: " + opt.encode);
            }

            // Write output file
            string outpath = opt.outpath.value_or("output.enc");
            write_file_bytes(outpath, outbytes);

            // Create and write JSON header
            std::map<string, string> header;
            header["alg"] = "AES-" + std::to_string(key.size() * 8);
            header["mode"] = opt.mode;
            header["encode"] = actual_encode;

            if (!enc.iv.empty())
                header["iv"] = bytes_to_hex(enc.iv);

            if (enc.tag)
                header["tag"] = bytes_to_hex(*enc.tag);

            if (!aad.empty())
                header["aad"] = bytes_to_hex(aad);

            if (!enc.note.empty())
                header["note"] = enc.note;

            header["timestamp"] = std::to_string(std::time(nullptr));

            if (opt.aead)
                header["aead"] = "true";

            string hdrtext = make_header_json(header);
            write_header_json(outpath, hdrtext);

            if (opt.verbose)
            {
                cout << "Encryption successful!\n";
                cout << "  Output: " << outpath << "\n";
                cout << "  Header: " << outpath << ".json\n";
                cout << "  Mode: " << opt.mode << "\n";
                cout << "  Key size: " << (key.size() * 8) << " bits\n";
                if (!enc.iv.empty())
                    cout << "  IV/Nonce: " << bytes_to_hex(enc.iv) << "\n";
                if (enc.tag)
                    cout << "  Auth Tag: " << bytes_to_hex(*enc.tag) << "\n";
            }
            else
            {
                cout << "OK - Encrypted " << input_bytes.size() << " bytes\n";
            }

            return 0;
        }

        // ========== DECRYPTION ==========
        else if (opt.cmd == "dec")
        {
            if (!opt.inpath)
                throw std::runtime_error("Decryption requires --in parameter with ciphertext file");

            // Read JSON header
            string json_hdr_path = *opt.inpath + ".json";
            std::ifstream jfs(json_hdr_path);
            if (!jfs)
                throw std::runtime_error("Missing header JSON: " + json_hdr_path);

            std::stringstream ss;
            ss << jfs.rdbuf();
            string jtxt = ss.str();

            // Parse header fields
            auto mode_hdr = read_json_field(jtxt, "mode");
            if (mode_hdr)
            {
                string mm = *mode_hdr;
                for (auto &c : mm)
                    if (c >= 'a' && c <= 'z')
                        c = c - 'a' + 'A';
                opt.mode = mm;
            }

            optional<vector<uint8_t>> hdr_iv = std::nullopt;
            if (auto ivs = read_json_field(jtxt, "iv"))
                hdr_iv = hex_to_bytes(*ivs);

            optional<vector<uint8_t>> hdr_tag = std::nullopt;
            if (auto t = read_json_field(jtxt, "tag"))
                hdr_tag = hex_to_bytes(*t);

            auto encode_hdr = read_json_field(jtxt, "encode");
            string in_encode = encode_hdr ? *encode_hdr : "raw";

            // Read and optionally load AAD from header
            if (auto aad_hdr = read_json_field(jtxt, "aad"))
            {
                if (aad.empty()) // Only use header AAD if not provided via CLI
                    aad = hex_to_bytes(*aad_hdr);
            }

            // Decode input based on encoding in header
            vector<uint8_t> ct_bytes;
            if (in_encode == "hex")
            {
                string s(input_bytes.begin(), input_bytes.end());
                // Remove whitespace
                s.erase(std::remove_if(s.begin(), s.end(), ::isspace), s.end());
                ct_bytes = hex_to_bytes(s);
            }
            else if (in_encode == "base64")
            {
                string s(input_bytes.begin(), input_bytes.end());
                ct_bytes = base64_to_bytes(s);
            }
            else
            {
                ct_bytes = input_bytes;
            }

            // Override with CLI-provided IV if given
            if (iv_opt)
                hdr_iv = iv_opt;

            // Perform decryption
            DecResult dec = aes_decrypt_mode(opt.mode, key, hdr_iv, aad, ct_bytes, hdr_tag, opt.verbose, opt.no_padding);

            if (!dec.auth_ok)
            {
                throw std::runtime_error("AUTHENTICATION FAILED: " + dec.note);
            }

            // Write decrypted output
            string outpath = opt.outpath.value_or("output.dec");
            write_file_bytes(outpath, dec.pt);

            if (opt.verbose)
            {
                cout << "Decryption successful!\n";
                cout << "  Output: " << outpath << "\n";
                cout << "  Mode: " << opt.mode << "\n";
                cout << "  Recovered: " << dec.pt.size() << " bytes\n";
                if (!dec.note.empty())
                    cout << "  Note: " << dec.note << "\n";
            }
            else
            {
                cout << "OK - Decrypted " << dec.pt.size() << " bytes\n";
            }

            return 0;
        }
        else
        {
            throw std::runtime_error("Unknown command: " + opt.cmd);
        }
    }
    catch (const CryptoPP::Exception &e)
    {
        cerr << "CryptoPP Error: " << e.what() << "\n";
        return 1;
    }
    catch (const std::exception &e)
    {
        cerr << "Error: " << e.what() << "\n";
        return 1;
    }
    catch (...)
    {
        cerr << "Unknown error occurred\n";
        return 1;
    }
}