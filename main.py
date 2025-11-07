from gui import EmailCheckerGUI
import tkinter as tk

def main():
    root = tk.Tk()
    app = EmailCheckerGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()
