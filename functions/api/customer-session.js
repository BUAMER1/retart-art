export function onRequest(){return Response.json({error:'account service retired'},{status:410,headers:{'Cache-Control':'no-store'}});}
