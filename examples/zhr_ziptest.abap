REPORT ZHR_ZIPTEST.

  parameters p_pass type string default 'password' lower case.

  parameters r_key128 radiobutton group keyl.
  parameters r_key192 radiobutton group keyl.
  parameters r_key256 radiobutton group keyl default 'X'.

  parameters p_unicod type flag as checkbox.

START-OF-SELECTION.
  perform start_of_selecton.


 form start_of_selecton.
   types:
      begin of ty_ps_bin_file,
         name  type string,
         size  type i,
         data  type solix_tab,
      end of ty_ps_bin_file.

   data lv_ret_code type i.
   data lv_usr_axn  type i.
   data lv_filename type string.
   data lwa_bindata type ty_ps_bin_file.

   data: it_bindata        type standard table of ty_ps_bin_file,
         it_filetab        type filetable,
         lv_dest_filepath  type string,
         it_zip_bin_data   type standard table of raw255,
         lv_zip_size       type i.

   data: lo_zip          type ref to zcl_devlex_zip_crypt, 
         lv_xstring      type xstring,
         lv_zip_xstring  type xstring,
         lv_path         type string.

   cl_gui_frontend_services=>file_open_dialog(
      exporting
        window_title   = 'Select file'
        multiselection = 'X'
      changing
        file_table     = it_filetab
        rc             = lv_ret_code
        user_action    = lv_usr_axn
      exceptions
        file_open_dialog_failed = 1
        cntl_error              = 2
        error_no_gui            = 3
        not_supported_by_gui    = 4
        others                  = 5 ).

   loop at it_filetab into data(lwa_file).
     lv_filename = lwa_file-filename.

     cl_gui_frontend_services=>gui_upload(
        exporting
          filename   = lv_filename
          filetype   = 'BIN'
        importing
          filelength = lwa_bindata-size
        changing
          data_tab   = lwa_bindata-data
        exceptions
          others     = 19 ).

     call function 'SO_SPLIT_FILE_AND_PATH'
        exporting
          full_name     = lv_filename
        importing
          stripped_name = lwa_bindata-name
        exceptions
          x_error       = 1
          others        = 2.

     append lwa_bindata to it_bindata.

   endloop.

   create object lo_zip.

   lo_zip->support_unicode_names = p_unicod.
   lo_zip->set_pass( p_pass ).

   case 'X'.
     when r_key128. lo_zip->set_key_len( 128 ).
     when r_key192. lo_zip->set_key_len( 192 ).
     when r_key256. lo_zip->set_key_len( 256 ).
   endcase.

   loop at it_bindata assigning field-symbol(<lwa_bindata>).
      call function 'SCMS_BINARY_TO_XSTRING'
        exporting
          input_length = <lwa_bindata>-size
        importing
          buffer       = lv_xstring
        tables
          binary_tab   = <lwa_bindata>-data
        exceptions
          failed = 1
          others = 2.

      lo_zip->add( name = <lwa_bindata>-name  content = lv_xstring ).
   endloop.

   lv_zip_xstring = lo_zip->save( ).

   call function 'SCMS_XSTRING_TO_BINARY'
      exporting
        buffer        = lv_zip_xstring
      importing
        output_length = lv_zip_size
      tables
        binary_tab    = it_zip_bin_data.

   cl_gui_frontend_services=>file_save_dialog(
       exporting
         window_title = 'Select the File Save Location'
         file_filter  = '(*.zip)|*.zip|'
      changing
         filename     = lv_filename
         path         = lv_path
         fullpath     = lv_dest_filepath
      exceptions
         cntl_error           = 1
         error_no_gui         = 2
         not_supported_by_gui = 3
         others               = 4 ).

   cl_gui_frontend_services=>gui_download(
       exporting
         bin_filesize = lv_zip_size
         filename     = lv_dest_filepath
         filetype     = 'BIN'
      importing
         filelength   = lv_zip_size
      changing
         data_tab     = it_zip_bin_data ).

  endform.
