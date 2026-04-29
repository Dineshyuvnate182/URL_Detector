# start_all.ps1
Start-Process python -ArgumentList "app.py" -NoNewWindow -WorkingDirectory "c:\Users\DINESH\OneDrive\Desktop\threatURL\threatscope\sandbox"
Start-Process node -ArgumentList "src/index.js" -NoNewWindow -WorkingDirectory "c:\Users\DINESH\OneDrive\Desktop\threatURL\threatscope\backend"
Start-Process npm -ArgumentList "run dev" -NoNewWindow -WorkingDirectory "c:\Users\DINESH\OneDrive\Desktop\threatURL\threatscope\frontend"
