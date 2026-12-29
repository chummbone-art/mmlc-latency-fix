Mega Man Legacy Collection has one extra frame of input lag due to an ordering mistake in the code.
This patches this mistake and adds in an experimental Run Ahead mode. 

To enable it, simply move the two files into the Suzy folder in /.local/share/Steam/steamapps/common/Suzy
Then set the Launch Parameters to include these (toggle them on and off)
WINEDLLOVERRIDES="xinput1_3=n,b" PROTEUS_RUNAHEAD=1 PROTEUS_FIX=1 

This has only been tested on Fedora Linux and there are no plans for a Windows version. 
I would suggest disabling vsync/fancy compositors to improve latency more. 
