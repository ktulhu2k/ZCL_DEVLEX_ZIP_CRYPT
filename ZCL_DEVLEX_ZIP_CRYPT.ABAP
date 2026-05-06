class ZCL_DEVLEX_ZIP_CRYPT definition
  public
  final
  create public .

public section.
  type-pools ABAP .
*"* public components of class ZCL_DEVLEX_ZIP_CRYPT
*"* do not include other source files here!!!
  type-pools IHTTP .

  types:
    BEGIN OF T_FILE,
           name TYPE string,
           date TYPE d,
           time TYPE t,
           size TYPE i,
         END OF T_FILE .
  types:
    T_FILES TYPE STANDARD TABLE OF T_FILE .
  types:
    BEGIN OF T_SPLICE_ENTRY,
           name       TYPE string,
           offset     TYPE i,
           length     TYPE i,
           compressed TYPE i,
         END OF T_SPLICE_ENTRY .
  types:
    T_SPLICE_ENTRIES TYPE STANDARD TABLE OF T_SPLICE_ENTRY WITH DEFAULT KEY .
  types:
    ty_raw16 type x length 16 .
  types:
    ty_t_raw16 type table of  ty_raw16 .

  data FILES type T_FILES read-only .
  data SUPPORT_UNICODE_NAMES type ABAP_BOOL value ABAP_FALSE ##NO_TEXT.
  data CRYPTED type FLAG value 'X' ##NO_TEXT.
  data KEY_LEN_MANUALLY_SET type ABAP_BOOL value ABAP_FALSE ##NO_TEXT.
  data DETECTED_KEY_LEN type I read-only .

  methods LOAD
    importing
      !ZIP type XSTRING
    exceptions
      ZIP_PARSE_ERROR .
  methods SAVE
    returning
      value(ZIP) type XSTRING .
  methods GET
    importing
      !NAME type STRING optional
      value(INDEX) type I default 0
    exporting
      !CONTENT type XSTRING
    exceptions
      ZIP_INDEX_ERROR
      ZIP_DECOMPRESSION_ERROR .
  methods ADD
    importing
      !NAME type STRING
      !CONTENT type XSEQUENCE .
  methods DELETE
    importing
      !NAME type STRING optional
      value(INDEX) type I default 0
    exceptions
      ZIP_INDEX_ERROR .
  class-methods CRC32
    importing
      !CONTENT type XSTRING
    returning
      value(CRC32) type I .
  class-methods SPLICE
    importing
      !ZIP type XSTRING
      !SUPPORT_UNICODE type ABAP_BOOL default ABAP_FALSE
    returning
      value(ENTRIES) type T_SPLICE_ENTRIES .
  class-methods PBKDF2_SHA1_SALT_1000
    importing
      !IF_SALT type XSTRING
      !IF_PASSWORD type STRING
    exporting
      !EF_HASH type XSTRING .
  class-methods GET_KEYS
    importing
      !PASS type STRING
      !SALT type XSTRING
      !KEY_LEN type I
    exporting
      !KEY_CRYPT type XSTRING
      !PV type XSTRING
      !KEY_AUTH_CODE type XSTRING .
  class-methods CRYPT_AES_CTR
    importing
      !KEY type XSTRING
      !SOURCE type XSTRING
      !KEY_LEN type I optional
    returning
      value(RES) type XSTRING .
  methods SET_PASS
    importing
      !IPASS type STRING .
  methods SET_KEY_LEN
    importing
      !KEY_LEN type I .
  methods GET_DETECTED_KEY_LEN
    returning
      value(KEY_LEN) type I .
  class-methods GET_COUNTER_INCREMENT
    importing
      !I_DATA type XSTRING
    returning
      value(R_DATA) type XSTRING .
  class-methods CONVERT_XSTRING_TO_RAW16_TABLE
    importing
      !I_DATA type XSTRING
    exporting
      !ET_RAW16_TABLE type TY_T_RAW16 .
protected section.
*"* protected components of class ZCL_DEVLEX_ZIP_CRYPT
*"* do not include other source files here!!!
private section.
*"* private components of class ZCL_DEVLEX_ZIP_CRYPT
*"* do not include other source files here!!!

  types:
    BEGIN OF T_EXT,
           min_extract_version TYPE i,
           gen_flags           TYPE i,
           compressed          TYPE i,
           compsize            TYPE i,
           cryptcompsize       TYPE i,
           crc32(4)            TYPE x,
           filename_len        TYPE i,
           filename            TYPE xstring,
           extra_len           TYPE i,
           extra               TYPE xstring,
           content             TYPE xstring,
           cryptcontent        type xstring,
           salt                type xstring,
           pv                  type xstring,
           auth_codes          type xstring,
           aes_strength(1)     TYPE x,
         END OF T_EXT .
  types:
    T_EXTS TYPE STANDARD TABLE OF T_EXT .

  data EXTS type T_EXTS .
  class-data CRC32_MAP type XSTRING .
  data PASSWORD type STRING .
  data CRYPTO_KEY_LEN type I value 256 ##NO_TEXT.

  methods GEN_SALT
    returning
      value(SALT) type XSTRING .
ENDCLASS.



CLASS ZCL_DEVLEX_ZIP_CRYPT IMPLEMENTATION.


* <SIGNATURE>---------------------------------------------------------------------------------------+
* | Instance Public Method ZCL_DEVLEX_ZIP_CRYPT->ADD
* +-------------------------------------------------------------------------------------------------+
* | [--->] NAME                           TYPE        STRING
* | [--->] CONTENT                        TYPE        XSEQUENCE
* +--------------------------------------------------------------------------------------</SIGNATURE>
METHOD ADD.

  data lv_key_crypt type xstring.
  data lv_key_auth_code type xstring.
  data lv_hmac type xstring.

  FIELD-SYMBOLS: <file> TYPE t_file,
                 <ext>  TYPE t_ext.

  APPEND INITIAL LINE TO files ASSIGNING <file>.
  APPEND INITIAL LINE TO exts  ASSIGNING <ext>.

  <file>-name = name.
  <file>-date = sy-datum.
  <file>-time = sy-uzeit.
  <file>-size = XSTRLEN( content ).

* general purpose flag bit 11 (Language encoding flag (EFS)
  CONSTANTS: gen_flags_unicode(2) TYPE x VALUE '0800'.
  CONSTANTS: gen_flags_encode(2) TYPE x VALUE '0001'.

  CONSTANTS: gen_flags_extra_aes(11) TYPE x VALUE '0199070002004145030800'. "'0199070002004145030000'.
  CONSTANTS: gen_flags_extra_aes_rd(8) TYPE x VALUE '0199070002004145'.

  CONSTANTS: gen_flags_aes_128 TYPE x VALUE '01'.
  CONSTANTS: gen_flags_aes_192 TYPE x VALUE '02'.
  CONSTANTS: gen_flags_aes_256 TYPE x VALUE '03'.
  CONSTANTS: gen_flags_compress(2)   TYPE x VALUE '0800'.
  CONSTANTS: gen_flags_uncompress(2) TYPE x VALUE '0000'.


* see: http://www.pkware.com/documents/casestudies/APPNOTE.TXT, APPENDIX D
* zip normaly used IBM Code Page 437 mapped to SAP Printer EPESCP IBM 437

  DATA: conv       TYPE REF TO cl_abap_conv_out_ce,
        conv_cp437 TYPE REF TO cl_abap_conv_out_ce,
        conv_utf8  TYPE REF TO cl_abap_conv_out_ce,
        cp437      TYPE abap_encoding value '1107', " IBM 437
        utf8       TYPE abap_encoding value '4110'. " UTF-8
  if support_unicode_names = abap_true.
     conv = cl_abap_conv_out_ce=>create( encoding = utf8
                                      ignore_cerr = abap_true
                                      replacement = '#' ).
  else.
     conv = cl_abap_conv_out_ce=>create( encoding = cp437
                                      ignore_cerr = abap_true
                                      replacement = '#' ).
  endif.
  conv->convert( EXPORTING data = <file>-name IMPORTING buffer = <ext>-filename ).
  <ext>-filename_len = XSTRLEN( <ext>-filename ).
  if crypted = 'X'.
    <ext>-extra_len = 11.
    <ext>-extra     = gen_flags_extra_aes_rd.
    case crypto_key_len.
      when 128.
         <ext>-extra = <ext>-extra && gen_flags_aes_128.
      when 192.
         <ext>-extra = <ext>-extra && gen_flags_aes_192.
      when 256.
         <ext>-extra = <ext>-extra && gen_flags_aes_256.
      when others.
         <ext>-extra = <ext>-extra && gen_flags_aes_256.
    endcase.
    <ext>-extra = <ext>-extra && gen_flags_compress .
  else.
    <ext>-extra_len = 0.
    <ext>-extra     = ''.
  endif.
  <ext>-min_extract_version = 51.
  if support_unicode_names  = abap_true.
     <ext>-gen_flags        = gen_flags_unicode.
  else.
     <ext>-gen_flags        = 0.
  endif.

  if crypted = 'X'.
    <ext>-gen_flags =  <ext>-gen_flags + gen_flags_encode.
  endif.

  if <file>-size > 0.
    if crypted = 'X'.
      <ext>-compressed = 99.
      <ext>-crc32  = 0.
    else.
      <ext>-compressed = 8. " 8 gzip Deflate
      <ext>-crc32  = crc32( content ).
    endif.
    cl_abap_gzip=>compress_binary(
      exporting raw_in       = content
                raw_in_len   = <file>-size
      importing gzip_out     = <ext>-content
                gzip_out_len = <ext>-compsize ).
    if crypted = 'X'.
      <ext>-salt = gen_salt( ).
      get_keys( exporting pass = password   salt = <ext>-salt  key_len = crypto_key_len
                importing key_crypt = lv_key_crypt   pv = <ext>-pv   key_auth_code = lv_key_auth_code ).

      <ext>-cryptcontent = crypt_aes_ctr( key = lv_key_crypt
                                      key_len = crypto_key_len
                                       source = <ext>-content ) .

      try.
        cl_abap_hmac=>calculate_hmac_for_raw(
            exporting if_algorithm  = 'SHA1'   if_key = lv_key_auth_code  if_data = <ext>-cryptcontent
            importing ef_hmacxstring = lv_hmac ).
      catch cx_abap_message_digest.
      endtry.
      <ext>-auth_codes = lv_hmac(10).
      <ext>-cryptcompsize = <ext>-compsize + xstrlen( <ext>-salt ) + xstrlen( <ext>-pv ) +  xstrlen( <ext>-auth_codes ).
    endif.
  else. " folder
    <ext>-compressed        = 0. " gzip Stored
    <ext>-crc32             = 0.
    <ext>-compsize          = 0.
  endif.

ENDMETHOD.


* <SIGNATURE>---------------------------------------------------------------------------------------+
* | Static Public Method ZCL_DEVLEX_ZIP_CRYPT=>CONVERT_XSTRING_TO_RAW16_TABLE
* +-------------------------------------------------------------------------------------------------+
* | [--->] I_DATA                         TYPE        XSTRING
* | [<---] ET_RAW16_TABLE                 TYPE        TY_T_RAW16
* +--------------------------------------------------------------------------------------</SIGNATURE>
  method CONVERT_XSTRING_TO_RAW16_TABLE.
    data: lv_input_length     type int4,
          lv_number_of_blocks type int4,
          lv_block_cursor     type int4,
          lv_offset           type int4.

    field-symbols <raw16>  type ty_raw16.

    refresh et_raw16_table.

    lv_input_length = xstrlen( i_data ).
    lv_number_of_blocks = ceil( '1.0' * lv_input_length / 16 ).

    lv_block_cursor = 1.
    lv_offset = 0.

    while lv_block_cursor <= lv_number_of_blocks.
      append initial line to et_raw16_table assigning <raw16>.

      if lv_block_cursor < lv_number_of_blocks.
        <raw16> = i_data+lv_offset(16).
      else.
        <raw16> = i_data+lv_offset.
      endif.

      lv_block_cursor = lv_block_cursor + 1.
      lv_offset = lv_offset + 16.
    endwhile.
  endmethod.


* <SIGNATURE>---------------------------------------------------------------------------------------+
* | Static Public Method ZCL_DEVLEX_ZIP_CRYPT=>CRC32
* +-------------------------------------------------------------------------------------------------+
* | [--->] CONTENT                        TYPE        XSTRING
* | [<-()] CRC32                          TYPE        I
* +--------------------------------------------------------------------------------------</SIGNATURE>
METHOD CRC32.

* Let us ask our friendly neighbour whether there is a CRC32 in the kernel (thanks guys!)
  IF cl_http_utility=>is_ict_system_call_implemented( ihttp_scid_crc32_checksum ) IS INITIAL.
    SYSTEM-CALL ict                        "#EC CI_SYSTEMCALL
      DID
        ihttp_scid_crc32_checksum
      PARAMETERS
        content                            " > xstr
        crc32.                             " < unsigned int
    RETURN.
  ENDIF.

* Do the calculations by hand. This is going to be slow. This is going to be a pain.
* What is a man to do?

  CONSTANTS: magic_nr(4)  TYPE x VALUE 'EDB88320',
             mFFFFFFFF(4) TYPE x VALUE 'FFFFFFFF',
             m7FFFFFFF(4) TYPE x VALUE '7FFFFFFF',
             m00FFFFFF(4) TYPE x VALUE '00FFFFFF',
             m000000FF(4) TYPE x VALUE '000000FF',
             m000000(3)   TYPE x VALUE '000000'.

  IF XSTRLEN( crc32_map ) = 0.
    DO 256 TIMES.
      DATA: c(4) TYPE x, low_bit(4) TYPE x.
      c = sy-index - 1.
      DO 8 TIMES.
        low_bit = '00000001'. low_bit = c BIT-AND low_bit.   " c  & 1
        c = c DIV 2. c = c BIT-AND m7FFFFFFF. " c >> 1 (top is zero, but in ABAP signed!)
        IF low_bit IS NOT INITIAL.
          c = c BIT-XOR magic_nr.
        ENDIF.
      ENDDO.
      CONCATENATE crc32_map c INTO crc32_map IN BYTE MODE.
    ENDDO.
  ENDIF.

  DATA: len TYPE i, n TYPE i. "#EC *
  DATA: crc(4) TYPE x VALUE mFFFFFFFF, x4(4) TYPE x, idx(4) TYPE x.

  len = XSTRLEN( content ).
  DO len TIMES.
    n = sy-index - 1.
    CONCATENATE m000000 content+n(1) INTO idx IN BYTE MODE.
    idx = ( crc BIT-XOR idx ) BIT-AND m000000FF.
    idx = idx * 4.
    x4  = crc32_map+idx(4).
    crc = crc DIV 256. crc = crc BIT-AND m00FFFFFF. " c >> 8
    crc = x4 BIT-XOR crc.
  ENDDO.
  crc = crc BIT-XOR mFFFFFFFF.

  crc32 = crc.

ENDMETHOD.


* <SIGNATURE>---------------------------------------------------------------------------------------+
* | Static Public Method ZCL_DEVLEX_ZIP_CRYPT=>CRYPT_AES_CTR
* +-------------------------------------------------------------------------------------------------+
* | [--->] KEY                            TYPE        XSTRING
* | [--->] SOURCE                         TYPE        XSTRING
* | [--->] KEY_LEN                        TYPE        I(optional)
* | [<-()] RES                            TYPE        XSTRING
* +--------------------------------------------------------------------------------------</SIGNATURE>
  method CRYPT_AES_CTR.


    data it_i_data type ty_t_raw16.
    data length type i.
    data crypt_stream type xstring.
    data ciphertextblock type xstring.
    data lv_iv type xstring.
    data algorithm type string.
    data lv_x16 type ty_raw16.

    length =  xstrlen( source ).
    refresh it_i_data[].

    convert_xstring_to_raw16_table( exporting i_data = source importing et_raw16_table = it_i_data ).
    lv_iv = '01000000000000000000000000000000'.

    case key_len.
      when 128.
        algorithm = cl_sec_sxml_writer=>co_aes128_algorithm.
      when 192.
        algorithm = cl_sec_sxml_writer=>co_aes192_algorithm.
      when 256.
        algorithm = cl_sec_sxml_writer=>co_aes256_algorithm.
      when others.
        algorithm = cl_sec_sxml_writer=>co_aes256_algorithm.
    endcase.

    data(len_i_data) = lines( it_i_data ).
    loop at it_i_data assigning field-symbol(<lv_iraw16>).

       cl_sec_sxml_writer=>encrypt_iv( exporting key = key
                                           plaintext = lv_iv
                                                  iv = '00000000000000000000000000000000'
                                           algorithm = algorithm
                                       importing ciphertext = crypt_stream ).

       crypt_stream = crypt_stream+16(16).
       ciphertextblock =  <lv_iraw16> bit-xor crypt_stream .
       res =  res && ciphertextblock.
       lv_iv = get_counter_increment( lv_iv ).

    endloop.

    res = res(length).
  endmethod.


* <SIGNATURE>---------------------------------------------------------------------------------------+
* | Instance Public Method ZCL_DEVLEX_ZIP_CRYPT->DELETE
* +-------------------------------------------------------------------------------------------------+
* | [--->] NAME                           TYPE        STRING(optional)
* | [--->] INDEX                          TYPE        I (default =0)
* | [EXC!] ZIP_INDEX_ERROR
* +--------------------------------------------------------------------------------------</SIGNATURE>
METHOD DELETE.

  IF index = 0.
    READ TABLE files TRANSPORTING NO FIELDS WITH KEY name = name.
    IF sy-subrc IS NOT INITIAL.
      RAISE zip_index_error.  "#EC RAISE_OK
    ENDIF.
    index = sy-tabix.
  ENDIF.

  IF index < 1 OR index > LINES( files ).
    RAISE zip_index_error.  "#EC RAISE_OK
  ENDIF.

  DELETE files INDEX index.
  DELETE exts  INDEX index.

ENDMETHOD.


* <SIGNATURE>---------------------------------------------------------------------------------------+
* | Instance Private Method ZCL_DEVLEX_ZIP_CRYPT->GEN_SALT
* +-------------------------------------------------------------------------------------------------+
* | [<-()] SALT                           TYPE        XSTRING
* +--------------------------------------------------------------------------------------</SIGNATURE>
  method GEN_SALT.
    data _len  type i.

    case crypto_key_len.
      when 128. _len = 8.
      when 192. _len = 12.
      when 256. _len = 16.
      when others. _len = 16.
    endcase.

    call function 'GENERATE_SEC_RANDOM'
      exporting
        length = _len
      importing
        random =  salt
      exceptions
       others = 1.


  endmethod.


* <SIGNATURE>---------------------------------------------------------------------------------------+
* | Instance Public Method ZCL_DEVLEX_ZIP_CRYPT->GET
* +-------------------------------------------------------------------------------------------------+
* | [--->] NAME                           TYPE        STRING(optional)
* | [--->] INDEX                          TYPE        I (default =0)
* | [<---] CONTENT                        TYPE        XSTRING
* | [EXC!] ZIP_INDEX_ERROR
* | [EXC!] ZIP_DECOMPRESSION_ERROR
* +--------------------------------------------------------------------------------------</SIGNATURE>
METHOD GET.

  FIELD-SYMBOLS: <ext> TYPE t_ext.

* --- Resolve index by name if needed ---
  IF index IS INITIAL.
    READ TABLE files TRANSPORTING NO FIELDS WITH KEY name = name.
    IF sy-subrc IS NOT INITIAL.
      RAISE zip_index_error.
    ENDIF.
    index = sy-tabix.
  ENDIF.

  IF index < 1 OR index > LINES( files ).
    RAISE zip_index_error.
  ENDIF.

  READ TABLE exts INDEX index ASSIGNING <ext>.

* --- Handle empty/folder entries ---
  IF crypted  is initial and ( <ext>-compressed IS INITIAL OR <ext>-compressed = 0 ).
    content = <ext>-content.
    RETURN.
  ENDIF.

* === AES DECRYPTION LOGIC ===
  DATA: lv_needs_decrypt TYPE abap_bool VALUE abap_false.

* Check if entry was encrypted (AES marker or cryptcontent present)
  IF crypted = 'X' AND <ext>-cryptcompsize > 0 AND <ext>-cryptcontent IS NOT INITIAL.
    lv_needs_decrypt = abap_true.
  ENDIF.

  IF lv_needs_decrypt = abap_true.

    DATA: lv_key_crypt     TYPE xstring,
          lv_key_auth      TYPE xstring,
          lv_pv_expected   TYPE xstring,
          lv_decrypted     TYPE xstring,
          lv_hmac_calc     TYPE xstring,
          lv_password_ok   TYPE abap_bool VALUE abap_false.

* --- 1. Derive keys using PBKDF2 ---
    get_keys( EXPORTING pass          = password
                        salt          = <ext>-salt
                        key_len       = crypto_key_len
              IMPORTING key_crypt     = lv_key_crypt
                        pv            = lv_pv_expected
                        key_auth_code = lv_key_auth ).

* --- 2. Quick password check via Password Verifier (PV) ---
* The first 2 bytes of decrypted salt should match PV
* We do a simple check: derive PV from password+salt and compare
    IF <ext>-pv IS NOT INITIAL AND lv_pv_expected IS NOT INITIAL.
*     PV is first 2 bytes of derived key material - already in lv_pv_expected
      IF <ext>-pv = lv_pv_expected.
        lv_password_ok = abap_true.
      ENDIF.
    ELSE.
      lv_password_ok = abap_true. " Skip PV check if not available
    ENDIF.

    IF lv_password_ok <> abap_true.
      RAISE zip_decompression_error. " Wrong password
    ENDIF.



* --- 3. Decrypt content using AES-CTR (symmetric operation) ---
    lv_decrypted = crypt_aes_ctr( key     = lv_key_crypt
                                  key_len = crypto_key_len
                                  source  = <ext>-cryptcontent ).

* --- 5. Use decrypted content for decompression ---
    <ext>-content = lv_decrypted.
    <ext>-compsize = <ext>-cryptcompsize.
    <ext>-compressed = 8."NOT SURE

  ENDIF.
* === END AES DECRYPTION ===

* --- Decompression (Deflate/gzip) ---
  IF <ext>-compressed = 8.  " Deflate
    TRY.
        cl_abap_gzip=>decompress_binary(
          EXPORTING gzip_in     = <ext>-content
                    gzip_in_len = <ext>-compsize
          IMPORTING raw_out     = content ).
      CATCH cx_root.
        RAISE zip_decompression_error.
    ENDTRY.
  ELSEIF <ext>-compressed = 0.  " Stored (no compression)
    content = <ext>-content.
  ELSE.
    RAISE zip_decompression_error. " Unsupported compression method
  ENDIF.


* --- CRC32 validation (skip for encrypted - CRC is zero in AES format) ---
  IF crypted <> 'X' AND <ext>-crc32 <> 0.
    IF crc32( content ) <> <ext>-crc32.
      RAISE zip_decompression_error.
    ENDIF.
  ENDIF.

ENDMETHOD.


* <SIGNATURE>---------------------------------------------------------------------------------------+
* | Static Public Method ZCL_DEVLEX_ZIP_CRYPT=>GET_COUNTER_INCREMENT
* +-------------------------------------------------------------------------------------------------+
* | [--->] I_DATA                         TYPE        XSTRING
* | [<-()] R_DATA                         TYPE        XSTRING
* +--------------------------------------------------------------------------------------</SIGNATURE>
  METHOD GET_COUNTER_INCREMENT.
    constants one  type x length 1 value '01'.
    data len type i.
    data offset type i.
    data ind type i.
    data reverse type xstring.
    data reverse16 type x length 16.

    len = xstrlen( i_data ).

    ind = 0.
    do len times.
      ind = ind + 1.
      offset = len - ind.
      reverse = reverse && i_data+offset(1).
    enddo.

    reverse16 = reverse + one.
    reverse = reverse16.

    ind = 0.
    do len times.
      ind = ind + 1.
      offset = len - ind.
      r_data = r_data && reverse+offset(1).
    enddo.

  ENDMETHOD.


* <SIGNATURE>---------------------------------------------------------------------------------------+
* | Instance Public Method ZCL_DEVLEX_ZIP_CRYPT->GET_DETECTED_KEY_LEN
* +-------------------------------------------------------------------------------------------------+
* | [<-()] KEY_LEN                        TYPE        I
* +--------------------------------------------------------------------------------------</SIGNATURE>
  METHOD get_detected_key_len.
    key_len = detected_key_len.
  ENDMETHOD.


* <SIGNATURE>---------------------------------------------------------------------------------------+
* | Static Public Method ZCL_DEVLEX_ZIP_CRYPT=>GET_KEYS
* +-------------------------------------------------------------------------------------------------+
* | [--->] PASS                           TYPE        STRING
* | [--->] SALT                           TYPE        XSTRING
* | [--->] KEY_LEN                        TYPE        I
* | [<---] KEY_CRYPT                      TYPE        XSTRING
* | [<---] PV                             TYPE        XSTRING
* | [<---] KEY_AUTH_CODE                  TYPE        XSTRING
* +--------------------------------------------------------------------------------------</SIGNATURE>
  method GET_KEYS.
   data keys type xstring.
   data lv_salt type xstring.
   data key_len_in_bytes type i.

   lv_salt = salt.
   key_len_in_bytes = key_len / 8.
   data(key_len_in_bytes_doub) = key_len_in_bytes * 2.

   pbkdf2_sha1_salt_1000( exporting if_salt = lv_salt if_password = pass importing  ef_hash = keys ).
   key_crypt = keys(key_len_in_bytes) .
   key_auth_code = keys+key_len_in_bytes(key_len_in_bytes) .
   pv = keys+key_len_in_bytes_doub(2) .

  endmethod.


* <SIGNATURE>---------------------------------------------------------------------------------------+
* | Instance Public Method ZCL_DEVLEX_ZIP_CRYPT->LOAD
* +-------------------------------------------------------------------------------------------------+
* | [--->] ZIP                            TYPE        XSTRING
* | [EXC!] ZIP_PARSE_ERROR
* +--------------------------------------------------------------------------------------</SIGNATURE>
METHOD LOAD.

  CLEAR: files, exts.
  REFRESH: files, exts.

* Global offset
  DATA: offset TYPE i.

  DEFINE next.
    offset = offset + &1.
  END-OF-DEFINITION.

  DATA: w2(2) TYPE x, w4(4) TYPE x, xstr TYPE xstring.

  DEFINE read2.
    w2     = zip+offset(2).
    offset = offset + 2.
    CONCATENATE w2+1(1) w2+0(1) INTO xstr IN BYTE MODE.
    &1     = xstr.
  END-OF-DEFINITION.

  DEFINE read4.
    w4     = zip+offset(4).
    offset = offset + 4.
    CONCATENATE w4+3(1) w4+2(1) w4+1(1) w4+0(1) INTO xstr IN BYTE MODE.
    &1     = xstr.
  END-OF-DEFINITION.

  CONSTANTS: gen_flags_encrypted(2) TYPE x VALUE '0001',
             gen_flags_data_desc(2) TYPE x VALUE '0008',
             gen_flags_unicode(2)   TYPE x VALUE '0800',
             aes_extra_id(2)        TYPE x VALUE '9901'.

  DATA: conv       TYPE REF TO cl_abap_conv_in_ce,
        conv_cp437 TYPE REF TO cl_abap_conv_in_ce,
        conv_utf8  TYPE REF TO cl_abap_conv_in_ce.

  conv_cp437 = cl_abap_conv_in_ce=>create( encoding = '1107' ignore_cerr = abap_true replacement = '#' ).
  conv_utf8  = cl_abap_conv_in_ce=>create( encoding = '4110' ignore_cerr = abap_true replacement = '#' ).

  DATA: max_length TYPE i.
  max_length = XSTRLEN( zip ) - 4.

  WHILE offset < max_length AND zip+offset(1) = '00'.
    next 1.
  ENDWHILE.

  DATA: file_no TYPE i VALUE 0.
  FIELD-SYMBOLS: <file> TYPE t_file,
                 <ext>  TYPE t_ext.

  WHILE offset < max_length AND zip+offset(4) = '504B0304'.

    file_no = file_no + 1.
    APPEND INITIAL LINE TO files ASSIGNING <file>.
    APPEND INITIAL LINE TO exts  ASSIGNING <ext>.

    next  4.
    read2 <ext>-min_extract_version.
    read2 <ext>-gen_flags.
    read2 <ext>-compressed.

    DATA: msdos_time TYPE i, msdos_date TYPE i.
    read2 msdos_time.
    read2 msdos_date.
    read4 <ext>-crc32.
    read4 <ext>-compsize.
    read4 <file>-size.
    read2 <ext>-filename_len.
    read2 <ext>-extra_len.

* --- Filename & Encoding (ИСПРАВЛЕНО: BIT-AND) ---
    "DATA(lv_flags_hex) = VALUE x LENGTH 2.
    data lv_flags_hex(2) type x.
    data lv_x_0000(2) type x.
    lv_x_0000 = '0000'.

    lv_flags_hex = <ext>-gen_flags.
    IF ( lv_flags_hex BIT-AND gen_flags_unicode ) <> lv_x_0000 AND support_unicode_names = abap_true.
      conv = conv_utf8.
    ELSE.
      conv = conv_cp437.
    ENDIF.

    <ext>-filename = zip+offset(<ext>-filename_len).
    conv->convert( EXPORTING input = <ext>-filename IMPORTING data = <file>-name ).
    next <ext>-filename_len.

    <ext>-extra = zip+offset(<ext>-extra_len).
    next <ext>-extra_len.

* --- Parse AES Extra Field (0x9901) ---
    DATA: lv_is_aes TYPE abap_bool VALUE abap_false,
          lv_extra_off TYPE i VALUE 0,
          lv_extra_id(2) TYPE x,
          lv_extra_size TYPE i,
          lv_aes_strength TYPE x,
          lv_aes_act_comp TYPE i,
          lv_sz_x4(4) TYPE x.

    IF <ext>-compressed = 99.
      lv_is_aes = abap_true.

      WHILE lv_extra_off + 4 <= <ext>-extra_len.
        lv_extra_id = <ext>-extra+lv_extra_off(2).
        lv_extra_off = lv_extra_off + 2.

        DATA(lv_sz_bytes) = <ext>-extra+lv_extra_off(2).
        CONCATENATE lv_sz_bytes+1(1) lv_sz_bytes+0(1) INTO lv_sz_x4 IN BYTE MODE.
        lv_extra_size = lv_sz_x4.
        lv_extra_off = lv_extra_off + 2.

        IF lv_extra_id = aes_extra_id.
          IF lv_extra_off + 7 <= <ext>-extra_len.
            lv_extra_off = lv_extra_off + 4.
            lv_aes_strength = <ext>-extra+lv_extra_off(1).
            lv_extra_off = lv_extra_off + 1.
            DATA(lv_comp_bytes) = <ext>-extra+lv_extra_off(2).
            CONCATENATE lv_comp_bytes+1(1) lv_comp_bytes+0(1) INTO lv_sz_x4 IN BYTE MODE.
            lv_aes_act_comp = lv_sz_x4.
          ENDIF.
          EXIT.
        ELSE.
          lv_extra_off = lv_extra_off + lv_extra_size.
        ENDIF.
      ENDWHILE.

* --- Auto-detect Key Length ---
      IF key_len_manually_set = abap_false.
        CASE lv_aes_strength.
          WHEN '01'. crypto_key_len = 128.
          WHEN '02'. crypto_key_len = 192.
          WHEN '03'. crypto_key_len = 256.
          WHEN OTHERS. crypto_key_len = 256.
        ENDCASE.
        detected_key_len = crypto_key_len.
      ENDIF.
      <ext>-aes_strength = lv_aes_strength.
      <ext>-compressed = lv_aes_act_comp.
    ENDIF.

* --- Handle Data Descriptor Flag ---
    DATA: has_data_desc TYPE abap_bool.
    "data(lv_boolc) = boolc(  ( lv_flags_hex BIT-AND gen_flags_data_desc ) <> lv_x_0000 ).
    "has_data_desc = xsdbool( lv_boolc ).
    has_data_desc = xsdbool( ( lv_flags_hex BIT-AND gen_flags_data_desc ) <> lv_x_0000 ).

    DATA: cached_offset TYPE i.
    IF has_data_desc = abap_false.
      <ext>-content = zip+offset(<ext>-compsize).
      next <ext>-compsize.
    ELSE.
      cached_offset = offset.
      DATA: result_tab TYPE match_result_tab,
            "<match> LIKE LINE OF result_tab,
            l_fn_len TYPE i.

      FIND ALL OCCURRENCES OF <ext>-filename IN zip RESULTS result_tab IN BYTE MODE.
      SORT result_tab BY offset DESCENDING.

      LOOP AT result_tab ASSIGNING field-symbol(<match>).
        offset = <match>-offset - 46.
        IF zip+offset(4) <> '504B0102'. CONTINUE. ENDIF.
        offset = offset + 28.
        read2 l_fn_len.
        IF l_fn_len = XSTRLEN( <ext>-filename ). EXIT. ENDIF.
      ENDLOOP.

      offset = <match>-offset - 30.
      read4 <ext>-crc32.
      read4 <ext>-compsize.
      read4 <file>-size.
      next 18.
      offset = cached_offset.

      <ext>-content = zip+offset(<ext>-compsize).
      next <ext>-compsize.
      next 16.
    ENDIF.

* --- Split AES Content Stream: [Salt][PV(2)][Encrypted][Auth(10)] ---
    IF lv_is_aes = abap_true.
      DATA: lv_salt_len TYPE i,
            lv_total_len TYPE i,
            lv_data_off TYPE i,
            lv_enc_len TYPE i.

      CASE crypto_key_len.
        WHEN 128. lv_salt_len = 8.
        WHEN 192. lv_salt_len = 12.
        WHEN 256. lv_salt_len = 16.
        WHEN OTHERS. lv_salt_len = 16.
      ENDCASE.

      lv_total_len = XSTRLEN( <ext>-content ).
      IF lv_total_len >= lv_salt_len + 2 + 10.
        <ext>-salt = <ext>-content(lv_salt_len).
        <ext>-pv = <ext>-content+lv_salt_len(2).

        data(lv_total_len_minus_10) = lv_total_len - 10.
        <ext>-auth_codes = <ext>-content+lv_total_len_minus_10(10).

        lv_data_off = lv_salt_len + 2.
        lv_enc_len = lv_total_len - lv_salt_len - 2 - 10.
        <ext>-cryptcontent = <ext>-content+lv_data_off(lv_enc_len).
        <ext>-cryptcompsize = lv_enc_len."lv_total_len.
      ENDIF.
    ENDIF.

* --- Timestamps & Validation ---
    <file>-time = msdos=>from_time( msdos_time ).
    <file>-date = msdos=>from_date( msdos_date ).

    IF NOT ( <ext>-min_extract_version <= 51 ) OR
       NOT ( <ext>-compressed = 0 OR <ext>-compressed = 8 ) OR
       ( lv_is_aes = abap_true AND crypto_key_len <> 128 AND crypto_key_len <> 192 AND crypto_key_len <> 256 ).
      RAISE zip_parse_error.
    ENDIF.

    WHILE offset < max_length AND zip+offset(1) = '00'.
      next 1.
    ENDWHILE.

  ENDWHILE.


ENDMETHOD.


* <SIGNATURE>---------------------------------------------------------------------------------------+
* | Static Public Method ZCL_DEVLEX_ZIP_CRYPT=>PBKDF2_SHA1_SALT_1000
* +-------------------------------------------------------------------------------------------------+
* | [--->] IF_SALT                        TYPE        XSTRING
* | [--->] IF_PASSWORD                    TYPE        STRING
* | [<---] EF_HASH                        TYPE        XSTRING
* +--------------------------------------------------------------------------------------</SIGNATURE>
  method PBKDF2_SHA1_SALT_1000.

  constants:
      con_01(4) type x value '00000001',
      con_02(4) type x value '00000002',
      con_03(4) type x value '00000003',
      con_04(4) type x value '00000004'.

  field-symbols <fs_con> like con_01.

  data:
      lf_single_round_input  type xstring,
      lf_single_round_result type xstring,
      lf_pbkdf2_result       type xstring,
      lf_password            type xstring.

  data lv_index type numc2.

  data: conv   type ref to cl_abap_conv_out_ce,
        cp437  type abap_encoding value '1107'.

  conv = cl_abap_conv_out_ce=>create( encoding = cp437  ignore_cerr = abap_true replacement = '#' ).
  conv->convert( exporting data = if_password importing buffer = lf_password ).

  lv_index = 0.
  do 4 times.
    lv_index = lv_index + 1.

    clear : lf_single_round_input, lf_single_round_result, lf_pbkdf2_result.

    data(lv_con) = |CON_{ lv_index }|.
    assign (lv_con) to <fs_con>.
    check sy-subrc = 0.
    concatenate if_salt <fs_con> into lf_single_round_input in byte mode.

     try.
       cl_abap_hmac=>calculate_hmac_for_raw(
         exporting
           if_algorithm   = 'SHA1'
           if_key         = lf_password
           if_data        = lf_single_round_input
         importing
           ef_hmacxstring = lf_single_round_result ).
     catch cx_abap_message_digest.
       assert 1 = 0.
     endtry.

     lf_pbkdf2_result = lf_single_round_result.

     do 999 times.
        lf_single_round_input = lf_single_round_result.
        try.
          cl_abap_hmac=>calculate_hmac_for_raw(
            exporting
              if_algorithm   = 'SHA1'
              if_key         = lf_password
              if_data        = lf_single_round_input
            importing
              ef_hmacxstring = lf_single_round_result ).
        catch cx_abap_message_digest.
          assert 1 = 0.
        endtry.
        lf_pbkdf2_result = lf_pbkdf2_result bit-xor lf_single_round_result.
     enddo.

     ef_hash = ef_hash && lf_pbkdf2_result .

    enddo.

  endmethod.


* <SIGNATURE>---------------------------------------------------------------------------------------+
* | Instance Public Method ZCL_DEVLEX_ZIP_CRYPT->SAVE
* +-------------------------------------------------------------------------------------------------+
* | [<-()] ZIP                            TYPE        XSTRING
* +--------------------------------------------------------------------------------------</SIGNATURE>
METHOD SAVE.

* Documentation from: http://www.pkware.com/company/standards/appnote/appnote.txt

  CONSTANTS: gc_her(36) TYPE x VALUE '0A0020000000000001001800E8771643ED26D30174CE0F1E2F26D30174CE0F1E2F26D301'. " хз что это

  DATA: x2(2) TYPE x, x4(4) TYPE x.

  DEFINE writeX4.    " write xstring
    x4 = &2.
    CONCATENATE &1 x4 INTO &1 IN BYTE MODE.
  END-OF-DEFINITION.

  DEFINE write2.  " write two bytes from integer
    x2 = &2.
    CONCATENATE &1 x2+1(1) x2+0(1) INTO &1 IN BYTE MODE.
  END-OF-DEFINITION.

  DEFINE write4.  " write four bytes from integer
    x4 = &2.
    CONCATENATE &1 x4+3(1) x4+2(1) x4+1(1) x4+0(1) INTO &1 IN BYTE MODE.
  END-OF-DEFINITION.

* Process all files. We write in parallel the zip and the central directory to use later
  DATA: msdos_date TYPE i, msdos_time TYPE i.
  FIELD-SYMBOLS:  <file>  TYPE t_file,
                  <ext>   TYPE t_ext.
  DATA: dir TYPE xstring, start_offset(4) TYPE x.

  LOOP AT files ASSIGNING <file>.
    READ TABLE exts INDEX sy-tabix ASSIGNING <ext>.
    start_offset = XSTRLEN( zip ).

    msdos_time = msdos=>to_time( <file>-time ).
    msdos_date = msdos=>to_date( <file>-date ).

*   zip data stream
    writeX4  zip '504B0304'.                  " local file header signature
    write2   zip <ext>-min_extract_version.   " version needed to extract = 2.0 - File is compressed using Deflate
    write2   zip <ext>-gen_flags.             " general purpose bit flag
    write2   zip <ext>-compressed.            " compression method: deflated
    write2   zip msdos_time.                  " last mod file time
    write2   zip msdos_date.                  " last mod file date
    write4   zip <ext>-crc32.                 " crc-32
    if crypted = 'X'.
      write4   zip <ext>-cryptcompsize.       " crypto compressed size
    else.
      write4   zip <ext>-compsize.            " compressed size
    endif.
    write4   zip <file>-size.                 " uncompressed size
    write2   zip <ext>-filename_len.          " file name length
    write2   zip <ext>-extra_len.             " extra field length

*    CONCATENATE zip <ext>-filename <ext>-extra <ext>-content INTO zip IN BYTE MODE.
    CONCATENATE zip <ext>-filename <ext>-extra INTO zip IN BYTE MODE.
    if crypted = 'X'.
      CONCATENATE zip <ext>-salt <ext>-pv <ext>-cryptcontent <ext>-auth_codes INTO zip IN BYTE MODE.
    else.
      CONCATENATE zip <ext>-content INTO zip IN BYTE MODE.
    endif.

*   central directory stream (which has a lare duplicate sequence of zip header)
    DATA: dup_offset TYPE i. dup_offset = start_offset + 4.
    writeX4  dir '504B0102'.                  " central file header signature
                            " version made by (== pkzip 2.04g)
    if crypted = 'X'.
      write2   dir 63.
      CONCATENATE dir zip+dup_offset(24) INTO dir IN BYTE MODE.  " part which matches exactly zip header
      write2   dir 47.
    else.
      write2   dir 19.
      CONCATENATE dir zip+dup_offset(26) INTO dir IN BYTE MODE.  " part which matches exactly zip header
    endif.
    write2   dir  0.                          " file comment length
    write2   dir  0.                          " disk number start
    write2   dir  0.                          " internal file attributes
    if crypted = 'X'.
      write4   dir  32.
    else.
      write4   dir  0.                        " external file attributes
    endif.
    write4   dir  start_offset.               " relative offset of local header

    if crypted = 'X'.
      CONCATENATE dir <ext>-filename INTO dir IN BYTE MODE. "  + file name
      CONCATENATE dir gc_her INTO dir IN BYTE MODE.         "  не знаю, что это. скопировано с архивов от 7-zip
      CONCATENATE dir <ext>-extra INTO dir IN BYTE MODE.    "  + extra info
    else.
       CONCATENATE dir <ext>-filename  <ext>-extra INTO dir IN BYTE MODE.  " file name + extra info
    endif.

  ENDLOOP.

* Write Central Directory
  DATA: lines_files TYPE i.    lines_files = LINES( files ).
  DATA: xstrlen_dir TYPE i.    xstrlen_dir = XSTRLEN( dir ).
  DATA: offset_dir  TYPE i.    offset_dir  = XSTRLEN( zip ).

  CONCATENATE zip dir INTO zip IN BYTE MODE.
  writeX4  zip '504B0506'.                    " End of central directory
  write2   zip  0.                            " number of this disk
  write2   zip  0.                            " number of the disk with the start of the central directory
  write2   zip  lines_files.                  " total number of entries in the central directory on this disk
  write2   zip  lines_files.                  " total number of entries in the central directory
  write4   zip  xstrlen_dir.                  " size of the central directory
  write4   zip  offset_dir.                   " offset of start of central directory
  write2   zip  0.                            " ZIP file comment length

ENDMETHOD.


* <SIGNATURE>---------------------------------------------------------------------------------------+
* | Instance Public Method ZCL_DEVLEX_ZIP_CRYPT->SET_KEY_LEN
* +-------------------------------------------------------------------------------------------------+
* | [--->] KEY_LEN                        TYPE        I
* +--------------------------------------------------------------------------------------</SIGNATURE>
  METHOD set_key_len.
    "crypto_key_len = key_len.
    crypto_key_len = key_len.
    key_len_manually_set = abap_true.  " Пользователь задал явно — не переопределять
    detected_key_len   = key_len.      " Для совместимости с getter
  ENDMETHOD.


* <SIGNATURE>---------------------------------------------------------------------------------------+
* | Instance Public Method ZCL_DEVLEX_ZIP_CRYPT->SET_PASS
* +-------------------------------------------------------------------------------------------------+
* | [--->] IPASS                          TYPE        STRING
* +--------------------------------------------------------------------------------------</SIGNATURE>
  method SET_PASS.
    password = ipass.
    if password is not initial.
       crypted = 'X'.
     else.
       clear crypted.
     endif.
  endmethod.


* <SIGNATURE>---------------------------------------------------------------------------------------+
* | Static Public Method ZCL_DEVLEX_ZIP_CRYPT=>SPLICE
* +-------------------------------------------------------------------------------------------------+
* | [--->] ZIP                            TYPE        XSTRING
* | [--->] SUPPORT_UNICODE                TYPE        ABAP_BOOL (default =ABAP_FALSE)
* | [<-()] ENTRIES                        TYPE        T_SPLICE_ENTRIES
* +--------------------------------------------------------------------------------------</SIGNATURE>
METHOD SPLICE.

* ZIP format: http://www.pkware.com/company/standards/appnote/appnote.txt

  data: w2(2) type x, w4(4) type x, xstr type xstring.
  define read2.   "#EC NEEDED read two bytes as integer and move offset
    w2     = zip+offset(2).
    offset = offset + 2.
    concatenate w2+1(1) w2+0(1) into xstr in byte mode.
    &1     = xstr.
  end-of-definition.

  define read4.  "#EC NEEDED read four bytes as integer and move offset
    w4     = zip+offset(4).
    offset = offset + 4.
    concatenate w4+3(1) w4+2(1) w4+1(1) w4+0(1) into xstr in byte mode.
    &1     = xstr.
  end-of-definition.

* Global offset for moving through file
  data: offset  type i.
* The maximum length of the ZIP file for scanning.
  data: max_length type i.

  field-symbols:
        <entry>      like line of entries.
  data: filename_len type i,
        extra_len    type i,
        filename     type xstring.

  constants: gen_flags_data_descriptor(2) type x value '0008', " general purpose flag bit 3
             gen_flags_unicode(2) type x value '0800', " general purpose flag bit 11
             gen_flags_null(2) type x value '0000'.

  data:      gen_flags(2) type x.

  data   result_tab type match_result_tab.
  field-symbols <match> like line of result_tab.
  data: cached_offset type i.
  data: l_filename_length type i.

* We convert all filenames from xstring into string
* zip normally uses IBM Code Page 437 mapped to SAP Printer EPESCP IBM 437
* utf-8 is supported and detected automatically
  data: conv  type ref to cl_abap_conv_in_ce,
        conv_cp437 type ref to cl_abap_conv_in_ce,
        conv_utf8  type ref to cl_abap_conv_in_ce,
        cp437      type abap_encoding value '1107', " IBM 437
        utf8       type abap_encoding value '4110'. " UTF-8

  conv_cp437 = cl_abap_conv_in_ce=>create( encoding = cp437
                                        ignore_cerr = abap_true
                                        replacement = '#' ).
  conv_utf8  = cl_abap_conv_in_ce=>create( encoding = utf8
                                     ignore_cerr = abap_true
                                     replacement = '#' ).

* Start to decode new ZIP file
  clear:   entries.
  refresh: entries.

  max_length = xstrlen( zip ) - 4.

* strip 0000 buffer from some zips
  while offset < max_length and zip+offset(1) = '00'.
    next 1.
  endwhile.

* Extract information about all files.
  while zip+offset(4) = '504B0304'.  " local file header signature

    append initial line to entries assigning <entry>.

    offset = offset + 6.       " next 4=(header). read2 <ext>-min_extract_version.
    read2 gen_flags.
    read2 <entry>-compressed.  " compression method: deflated
    offset = offset + 8.       " read2 msdos_time. read2 msdos_date. read4 <ext>-crc32.
    read4 <entry>-length.      " compressed size
    offset = offset + 4.       " uncompressed size
    read2 filename_len.        " file name length
    read2 extra_len.           " extra field length

*   check encoding of filename
    if ( gen_flags bit-and gen_flags_unicode ) <> gen_flags_null and support_unicode = abap_true.
      conv = conv_utf8.  " utf-8 filename extension
    else.
      conv = conv_cp437. " IBM CP437
    endif.

    filename = zip+offset(filename_len).
    conv->convert( exporting input = filename importing data = <entry>-name ).
    next: filename_len, extra_len.
    <entry>-offset = offset.

*   check data descriptor flag
    if ( gen_flags bit-and gen_flags_data_descriptor ) <> gen_flags_null.
*     correct size must be read from central directory entry
      cached_offset = offset.
      find all occurrences of filename in zip results result_tab in byte mode.
      sort result_tab by offset descending.
      loop at result_tab assigning <match>.
        offset = <match>-offset - 18.
        read2 l_filename_length.
        if l_filename_length = xstrlen( filename ).
          exit.
        endif.
      endloop .

      offset = <match>-offset - 26.
      read4 <entry>-length.

*     reset position to local file header and data area
      offset = cached_offset.
      next <entry>-length.

*     skip data descriptor
      if zip+offset(4) = '504B0708'. "optional signature field
        next 16.
      else.
        next 12.
      endif.

    else.
      next <entry>-length.
    endif.

*   strip 0000 buffer from some zips
    while offset < max_length and zip+offset(1) = '00'.
      next 1.
    endwhile.

  endwhile.

  delete entries where length = 0.

ENDMETHOD.
ENDCLASS.