```abap
   data lo_zip type ref to zcl_devlex_zip_crypt.
   
   create object lo_zip.

   lo_zip->support_unicode_names = 'X'.
   lo_zip->set_pass( 'PASSWORD' ).
   lo_zip->set_key_len( 256 ).
   
   lo_zip->add( name = 'filename'  content = lv_xstring ).
   

   lv_zip_xstring = lo_zip->save( ).
   
   ......
   ......
   
   TRY.
      data lo_zip_r type ref to zcl_devlex_zip_crypt.
      data lv_result  type xstring.

      lo_zip_r = new #( ).
      lo_zip_r->support_unicode_names = 'X'.
      lo_zip_r->set_pass( 'PASSWORD' ).

      lo_zip_r->load( zip = lv_zip_xstring ).

      LOOP AT lo_zip_r->files INTO DATA(ls_file).
          lo_zip_r->get( EXPORTING name = ls_file-name
                        IMPORTING content = lv_result ).

          data(lv_content) = cl_bcs_convert=>xstring_to_string( iv_xstr = lv_result iv_cp = '4110' ).
      ENDLOOP.

     CATCH cx_root.
	  
	ENDTRY.

```
