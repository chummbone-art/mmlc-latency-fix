Mega Man Legacy Collection has a frame of input lag due to an ordering mistake in the code.
This patches this mistake and adds in an experimental Run Ahead mode. 

This has only been tested on Fedora Linux.
To enable it, simply move the two files into the Suzy folder in /.local/share/Steam/steamapps/common/Suzy
Then set the Launch Parameters to include these (toggle them on and off)
WINEDLLOVERRIDES="xinput1_3=n,b" PROTEUS_RUNAHEAD=1 PROTEUS_FIX=1 


I would also suggest
