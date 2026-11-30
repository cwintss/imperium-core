# SPDX-License-Identifier: MPL-2.0
"""Single owned libpq connection, standard library only. No installation/PATH changes.
Passwords come from libpq PGPASSFILE; never returned in errors or logging.
"""
import ctypes as C
import os,re
from pathlib import Path
class DatabaseError(Exception):
 def __init__(self,code):self.code=code;super().__init__('PostgreSQL SQLSTATE '+code)
class Connection:
 migration_pinned=True
 def __init__(self,libpq_dir,dbname,user,port=55432):
  for value in [dbname,user]:
   if not re.fullmatch('[a-z_][a-z0-9_]{0,62}',value):raise ValueError('Invalid connection identifier')
  if type(port)is not int or not 1<=port<=65535:raise ValueError('Invalid port')
  directory=Path(libpq_dir).resolve()
  self.search=os.add_dll_directory(str(directory))if os.name=='nt'else None
  self.lib=C.CDLL(str(directory/('libpq.dll'if os.name=='nt'else'libpq.so')))
  for name,ret,args in [('PQconnectdb',C.c_void_p,[C.c_char_p]),('PQstatus',C.c_int,[C.c_void_p]),('PQfinish',None,[C.c_void_p]),('PQexec',C.c_void_p,[C.c_void_p,C.c_char_p]),('PQresultStatus',C.c_int,[C.c_void_p]),('PQclear',None,[C.c_void_p]),('PQntuples',C.c_int,[C.c_void_p]),('PQnfields',C.c_int,[C.c_void_p]),('PQgetvalue',C.c_char_p,[C.c_void_p,C.c_int,C.c_int]),('PQgetisnull',C.c_int,[C.c_void_p,C.c_int,C.c_int]),('PQresultErrorField',C.c_char_p,[C.c_void_p,C.c_int])]:
   f=getattr(self.lib,name);f.restype=ret;f.argtypes=args
  self.ptr=self.lib.PQconnectdb(f'host=127.0.0.1 port={port} dbname={dbname} user={user} connect_timeout=3 application_name=imperium_migration'.encode())
  if not self.ptr or self.lib.PQstatus(self.ptr)!=0:self.close();raise DatabaseError('CONNECTION_UNKNOWN')
 def q(self,sql,parameters=None):
  if not self.ptr:raise DatabaseError('CONNECTION_UNKNOWN')
  if parameters is None:
   result=self.lib.PQexec(self.ptr,sql.encode('utf8'))
  else:
   # Use extended query protocol so credential values stay out of statement text.
   execute=self.lib.PQexecParams
   execute.restype=C.c_void_p
   execute.argtypes=[C.c_void_p,C.c_char_p,C.c_int,C.c_void_p,C.POINTER(C.c_char_p),C.c_void_p,C.c_void_p,C.c_int]
   values=(C.c_char_p*len(parameters))(*(None if value is None else str(value).encode('utf8') for value in parameters))
   result=execute(self.ptr,sql.encode('utf8'),len(values),None,values,None,None,0)
  if not result:raise DatabaseError('CONNECTION_UNKNOWN')
  try:
   if self.lib.PQresultStatus(result)not in(1,2):
    code=self.lib.PQresultErrorField(result,ord('C'));raise DatabaseError(code.decode()if code else'CONNECTION_UNKNOWN')
   return [[None if self.lib.PQgetisnull(result,i,j)else self.lib.PQgetvalue(result,i,j).decode('utf8')for j in range(self.lib.PQnfields(result))]for i in range(self.lib.PQntuples(result))]
  finally:self.lib.PQclear(result)
 def close(self):
  if getattr(self,'ptr',None):self.lib.PQfinish(self.ptr);self.ptr=None
  if getattr(self,'search',None):self.search.close();self.search=None
